package templates

import (
	"errors"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/store"
)

type route func(http.ResponseWriter, *http.Request, actor.Actor) error

func writeError(w http.ResponseWriter, err error) {
	var bad ValidationError
	var state StateError
	var envBad envelope.ValidationError
	var envState envelope.StateError
	switch {
	case isMissing(err):
		httpx.Error(w, http.StatusNotFound, "not_found", "resource not found")
	case errors.As(err, &bad):
		httpx.Error(w, http.StatusBadRequest, "validation_error", string(bad))
	case errors.As(err, &envBad):
		httpx.Error(w, http.StatusBadRequest, "validation_error", string(envBad))
	case errors.As(err, &state):
		httpx.Error(w, http.StatusConflict, "invalid_state", string(state))
	case errors.As(err, &envState):
		httpx.Error(w, http.StatusConflict, "invalid_state", string(envState))
	default:
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "could not complete the request")
	}
}

// Routes registers the template API endpoints on mux.
func (s *Service) Routes(mux *http.ServeMux) {
	handle := func(pattern string, h route) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			a, ok := actor.From(r.Context())
			if !ok || a.OrgID == "" || callerID(a) == "" {
				httpx.Error(w, http.StatusUnauthorized, "unauthenticated", "authentication required")
				return
			}
			if err := h(w, r, a); err != nil {
				writeError(w, err)
			}
		})
	}
	handle("POST /api/templates", s.handleCreate)
	handle("GET /api/templates", s.handleList)
	handle("GET /api/templates/{id}", s.handleGet)
	handle("GET /api/templates/{id}/document", s.handleDocument)
	handle("PATCH /api/templates/{id}", s.handleUpdate)
	handle("POST /api/templates/{id}/archive", s.handleArchive)
	handle("DELETE /api/templates/{id}", s.handleDelete)
	handle("POST /api/templates/{id}/envelopes", s.handleCreateEnvelope)
}

func templateID(r *http.Request) (string, error) {
	id, ok := strings.CutPrefix(r.PathValue("id"), publicIDPrefix)
	if !ok || id == "" {
		return "", store.ErrNotFound
	}
	return id, nil
}

func (s *Service) handleCreate(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	var tmpl Template
	var req createRequest
	ctx := r.Context()
	create := func(tx *store.Tx) error {
		var err error
		tmpl, err = createTemplate(ctx, tx, a, req)
		return err
	}
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	var err error
	if mediaType == "multipart/form-data" {
		src, ok := envelope.ReadTemplatePDF(w, r)
		if !ok {
			return nil
		}
		_, err = s.envelopes.UploadWith(ctx, a, src, func(tx *store.Tx, d envelope.Document) error {
			req = createRequest{Name: d.Title, DocumentID: d.ID, DocumentVersionID: d.VersionID}
			return create(tx)
		})
	} else {
		if !httpx.ReadJSON(w, r, &req) {
			return nil
		}
		err = s.db.InTx(ctx, create)
	}
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"template": tmpl})
	return nil
}

func (s *Service) handleGet(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	id, err := templateID(r)
	if err != nil {
		return err
	}
	tmpl, err := s.Get(r.Context(), a, id)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"template": tmpl})
	return nil
}

// handleDocument serves the PDF version the template pins, read and hash-checked from the blob store.
func (s *Service) handleDocument(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	id, err := templateID(r)
	if err != nil {
		return err
	}
	var version string
	if err := s.db.QueryRowContext(r.Context(), "SELECT document_version_id FROM templates WHERE id=? AND org_id=?", id, a.OrgID).Scan(&version); err != nil {
		return err
	}
	data, err := s.envelopes.VersionPDF(r.Context(), a.OrgID, version)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="template.pdf"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, err = w.Write(data)
	return err
}

func (s *Service) handleList(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	params := r.URL.Query()
	o := ListOptions{Query: params.Get("q"), Cursor: params.Get("cursor")}
	switch params.Get("include_archived") {
	case "", "false", "0":
	case "true", "1":
		o.IncludeArchived = true
	default:
		return ValidationError("invalid include_archived parameter")
	}
	if value := params.Get("limit"); value != "" {
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > 100 {
			return ValidationError("limit must be between 1 and 100")
		}
		o.Limit = n
	}
	result, err := s.List(r.Context(), a, o)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"templates": result.Templates, "next_cursor": result.NextCursor})
	return nil
}

func (s *Service) handleUpdate(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	id, err := templateID(r)
	if err != nil {
		return err
	}
	var req updateRequest
	if !httpx.ReadJSON(w, r, &req) {
		return nil
	}
	tmpl, err := s.updateTemplate(r.Context(), a, id, req)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"template": tmpl})
	return nil
}

func (s *Service) handleArchive(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	id, err := templateID(r)
	if err != nil {
		return err
	}
	tmpl, err := s.archiveTemplate(r.Context(), a, id)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"template": tmpl})
	return nil
}

func (s *Service) handleDelete(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	id, err := templateID(r)
	if err != nil {
		return err
	}
	if _, err := s.archiveTemplate(r.Context(), a, id); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Service) handleCreateEnvelope(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	id, err := templateID(r)
	if err != nil {
		return err
	}
	var req EnvelopeRequest
	if !httpx.ReadJSON(w, r, &req) {
		return nil
	}
	ctx := r.Context()
	if peer, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		ctx = envelope.WithClientIP(ctx, peer.Addr().String())
	}
	env, err := s.CreateEnvelope(ctx, a, id, req)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"envelope": env})
	return nil
}
