package templates

import (
	"errors"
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
	var req createRequest
	if !httpx.ReadJSON(w, r, &req) {
		return nil
	}
	tmpl, err := s.createTemplate(r.Context(), a, req)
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
	ctx := r.Context()
	var tmpl Template
	err = s.db.InTx(ctx, func(tx *store.Tx) error {
		var err error
		tmpl, err = readTemplate(ctx, tx, id, a.OrgID, false)
		if err != nil {
			return err
		}
		return tmpl.load(ctx, tx)
	})
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"template": tmpl})
	return nil
}

func (s *Service) handleList(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	params := r.URL.Query()
	query := selectTemplate + " WHERE t.org_id = ?"
	args := []any{a.OrgID}

	switch params.Get("include_archived") {
	case "", "false", "0":
		query += " AND t.archived_at IS NULL"
	case "true", "1":
	default:
		return ValidationError("invalid include_archived parameter")
	}

	if q := strings.ToLower(strings.TrimSpace(params.Get("q"))); q != "" {
		q = strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(q)
		match := "%" + q + "%"
		query += ` AND (lower(t.name) LIKE ? ESCAPE '!' OR lower(t.description) LIKE ? ESCAPE '!')`
		args = append(args, match, match)
	}

	if cursor := params.Get("cursor"); cursor != "" {
		id, ok := strings.CutPrefix(cursor, publicIDPrefix)
		if !ok || id == "" {
			return ValidationError("invalid cursor")
		}
		query += " AND t.id < ?"
		args = append(args, id)
	}

	limit := 50
	if value := params.Get("limit"); value != "" {
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > 100 {
			return ValidationError("limit must be between 1 and 100")
		}
		limit = n
	}

	query += " ORDER BY t.id DESC LIMIT ?"
	args = append(args, limit+1)

	ctx := r.Context()
	items := []Summary{}
	var nextCursor *string
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		var page []Template
		for rows.Next() {
			t, err := scanTemplate(rows)
			if err != nil {
				rows.Close()
				return err
			}
			page = append(page, t)
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return err
		}
		if len(page) > limit {
			page = page[:limit]
			next := publicIDPrefix + page[limit-1].ID
			nextCursor = &next
		}
		ids := make([]string, len(page))
		for i, t := range page {
			ids[i] = t.ID
		}
		roles, err := rolesByTemplate(ctx, tx, ids)
		if err != nil {
			return err
		}
		for _, t := range page {
			t.Roles = roles[t.ID]
			t.ID = publicIDPrefix + t.ID
			items = append(items, t.Summary)
		}
		return nil
	})
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"templates": items, "next_cursor": nextCursor})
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
	var req createEnvelopeRequest
	if !httpx.ReadJSON(w, r, &req) {
		return nil
	}
	ctx := r.Context()
	if peer, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		ctx = envelope.WithClientIP(ctx, peer.Addr().String())
	}
	env, err := s.createEnvelopeFromTemplate(ctx, a, id, req)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"envelope": env})
	return nil
}
