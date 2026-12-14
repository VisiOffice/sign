package envelope

import (
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/store"
)

type requestIPKey struct{}

type route func(http.ResponseWriter, *http.Request, actor.Actor) error

func writeError(w http.ResponseWriter, err error) {
	var bad ValidationError
	var state StateError
	switch {
	case missing(err):
		httpx.Error(w, 404, "not_found", "resource not found")
	case errors.As(err, &bad):
		httpx.Error(w, 400, "validation_error", string(bad))
	case errors.As(err, &state):
		httpx.Error(w, 409, "invalid_state", string(state))
	case errors.Is(err, blob.ErrIntegrity):
		httpx.Error(w, 500, "integrity_error", "document integrity check failed")
	default:
		httpx.Error(w, 500, "internal_error", "could not complete the request")
	}
}

func (s *Service) Routes(mux *http.ServeMux) {
	handle := func(pattern string, h route) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			a, ok := actor.From(r.Context())
			if !ok || a.OrgID == "" || caller(a).ID == "" {
				httpx.Error(w, 401, "unauthenticated", "authentication required")
				return
			}
			if peer, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
				r = r.WithContext(WithClientIP(r.Context(), peer.Addr().String()))
			}
			if err := h(w, r, a); err != nil {
				writeError(w, err)
			}
		})
	}
	handle("POST /api/documents", s.uploadDocument)
	handle("POST /api/envelopes", s.create)
	handle("GET /api/envelopes", s.list)
	handle("GET /api/envelopes/{id}", s.detail)
	handle("PATCH /api/envelopes/{id}", s.detail)
	handle("DELETE /api/envelopes/{id}", s.detail)
	handle("POST /api/envelopes/{id}/send", s.detail)
	handle("POST /api/envelopes/{id}/correct", s.detail)
	handle("POST /api/envelopes/{id}/void", s.detail)
	handle("POST /api/envelopes/{id}/self-sign", s.detail)
	handle("GET /api/envelopes/{id}/document", s.download)
}

func (s *Service) uploadDocument(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	u, ok := readUpload(w, r)
	if !ok {
		return nil
	}
	doc, err := s.Upload(r.Context(), a, u)
	if err != nil {
		return err
	}
	httpx.JSON(w, 201, map[string]any{"document": doc})
	return nil
}

func (s *Service) create(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	var req struct {
		DocumentID string `json:"document_id"`
		VersionID  string `json:"document_version_id"`
		Title      string `json:"title"`
	}
	ctx := r.Context()
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		u, ok := readUpload(w, r)
		if !ok {
			return nil
		}
		d, err := s.Upload(ctx, a, u)
		if err != nil {
			return err
		}
		req.DocumentID = d.ID
	} else if !httpx.ReadJSON(w, r, &req) {
		return nil
	}
	var p Patch
	if strings.TrimSpace(req.Title) != "" {
		p.Title = &req.Title
	}
	result, err := s.Create(ctx, a, req.DocumentID, req.VersionID, p, nil)
	if err != nil {
		return err
	}
	httpx.JSON(w, 201, map[string]any{"envelope": result})
	return nil
}
func envelopeID(r *http.Request) (string, error) {
	id, ok := strings.CutPrefix(r.PathValue("id"), "sr_")
	if !ok || id == "" {
		return "", store.ErrNotFound
	}
	return id, nil
}

func (s *Service) detail(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	id, err := envelopeID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	var result Envelope
	switch r.Pattern {
	case "PATCH /api/envelopes/{id}":
		var p Patch
		if !httpx.ReadJSON(w, r, &p) {
			return nil
		}
		result, err = s.Update(ctx, a, id, p)
	case "POST /api/envelopes/{id}/send":
		var o SendOptions
		if r.ContentLength != 0 && !httpx.ReadJSON(w, r, &o) {
			return nil
		}
		result, err = s.Send(ctx, a, id, o)
	case "POST /api/envelopes/{id}/correct":
		var c Correction
		if !httpx.ReadJSON(w, r, &c) {
			return nil
		}
		result, err = s.Correct(ctx, a, id, c)
	case "POST /api/envelopes/{id}/void":
		var req struct {
			Reason string `json:"reason"`
		}
		if !httpx.ReadJSON(w, r, &req) {
			return nil
		}
		result, err = s.Void(ctx, a, id, req.Reason)
	case "POST /api/envelopes/{id}/self-sign":
		var req struct {
			Fields  []Submission `json:"fields"`
			Consent string       `json:"consent_text"`
		}
		if !httpx.ReadJSON(w, r, &req) {
			return nil
		}
		result, err = s.SelfSign(ctx, a, id, req.Fields, req.Consent)
	case "DELETE /api/envelopes/{id}":
		if err = s.DeleteDraft(ctx, a, id); err != nil {
			return err
		}
		w.WriteHeader(204)
		return nil
	default:
		result, err = s.Get(ctx, a, id)
	}
	if err != nil {
		return err
	}
	httpx.JSON(w, 200, map[string]any{"envelope": result})
	return nil
}

func (s *Service) download(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	id, err := envelopeID(r)
	if err != nil {
		return err
	}
	e, err := readEnvelope(r.Context(), s.db, id, a.OrgID, false)
	if err != nil {
		return err
	}
	if v := r.URL.Query().Get("variant"); v != "" && v != "original" {
		return store.ErrNotFound
	}
	data, err := blob.ReadAll(r.Context(), s.blobs, e.blobKey, e.SHA)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="document.pdf"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, err = w.Write(data)
	return err
}

func (s *Service) list(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	params := r.URL.Query()
	o := ListOptions{Tab: params.Get("tab"), Status: params.Get("status"), Query: params.Get("q"), Cursor: params.Get("cursor")}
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
	httpx.JSON(w, 200, map[string]any{"counts": result.Counts, "envelopes": result.Envelopes, "next_cursor": result.NextCursor})
	return nil
}
