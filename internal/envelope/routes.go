package envelope

import (
	"context"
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
				r = r.WithContext(context.WithValue(r.Context(), requestIPKey{}, peer.Addr().String()))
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
	handle("POST /api/envelopes/{id}/void", s.detail)
	handle("POST /api/envelopes/{id}/self-sign", s.detail)
	handle("GET /api/envelopes/{id}/document", s.download)
}

func (s *Service) uploadDocument(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	u, ok := readUpload(w, r)
	if !ok {
		return nil
	}
	doc, err := s.upload(r.Context(), a, u)
	if err != nil {
		return err
	}
	httpx.JSON(w, 201, map[string]any{"document": doc})
	return nil
}

func (s *Service) create(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	var req struct {
		DocumentID string `json:"document_id"`
		Title      string `json:"title"`
	}
	ctx := r.Context()
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		u, ok := readUpload(w, r)
		if !ok {
			return nil
		}
		d, err := s.upload(ctx, a, u)
		if err != nil {
			return err
		}
		req.DocumentID = d.ID
	} else if !httpx.ReadJSON(w, r, &req) {
		return nil
	}
	var result envelope
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		id, err := createDraft(ctx, tx, a, req.DocumentID, req.Title)
		if err != nil {
			return err
		}
		result, err = readEnvelope(ctx, tx, id, a.OrgID, false)
		if err != nil {
			return err
		}
		return result.load(ctx, tx, a)
	})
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

type mutation func(context.Context, *store.Tx, actor.Actor, envelope) error

func (s *Service) detail(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	id, err := envelopeID(r)
	if err != nil {
		return err
	}
	var change mutation
	switch r.Pattern {
	case "PATCH /api/envelopes/{id}":
		var p draftPatch
		if !httpx.ReadJSON(w, r, &p) {
			return nil
		}
		change = func(ctx context.Context, tx *store.Tx, a actor.Actor, e envelope) error {
			return patch(ctx, tx, a, e, p)
		}
	case "POST /api/envelopes/{id}/send":
		var req sendRequest
		if r.ContentLength != 0 && !httpx.ReadJSON(w, r, &req) {
			return nil
		}
		change = func(ctx context.Context, tx *store.Tx, a actor.Actor, e envelope) error {
			return send(ctx, tx, a, e, req)
		}
	case "POST /api/envelopes/{id}/void":
		var req struct {
			Reason string `json:"reason"`
		}
		if !httpx.ReadJSON(w, r, &req) {
			return nil
		}
		change = func(ctx context.Context, tx *store.Tx, a actor.Actor, e envelope) error {
			return voidEnvelope(ctx, tx, a, e, req.Reason)
		}
	case "POST /api/envelopes/{id}/self-sign":
		var req struct {
			Fields  []Submission `json:"fields"`
			Consent string       `json:"consent_text"`
		}
		if !httpx.ReadJSON(w, r, &req) {
			return nil
		}
		change = func(ctx context.Context, tx *store.Tx, a actor.Actor, e envelope) error {
			return selfSign(ctx, tx, a, e, req.Fields, req.Consent)
		}
	}

	ctx := r.Context()
	var result envelope
	err = s.db.InTx(ctx, func(tx *store.Tx) error {
		e, err := readEnvelope(ctx, tx, id, a.OrgID, true)
		if err != nil {
			return err
		}
		if r.Method == http.MethodDelete {
			if e.Status != "draft" {
				return StateError("only a draft can be deleted")
			}
			_, err = tx.ExecContext(ctx, "UPDATE envelopes SET deleted_at=? WHERE id=?", store.Now(), id)
			return err
		}
		if change != nil {
			if err = change(ctx, tx, a, e); err != nil {
				return err
			}
			e, err = readEnvelope(ctx, tx, id, a.OrgID, false)
			if err != nil {
				return err
			}
		}
		result = e
		return result.load(ctx, tx, a)
	})
	if err != nil {
		return err
	}
	if r.Method == http.MethodDelete {
		w.WriteHeader(204)
		return nil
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
	query := selectEnvelope + " WHERE e.org_id=? AND e.deleted_at IS NULL"
	args := []any{a.OrgID}
	switch params.Get("tab") {
	case "":
	case "waiting":
		query += " AND status='sent'"
	case "draft":
		query += " AND status='draft'"
	case "completed":
		query += " AND status IN ('completed','voided','declined','expired')"
	default:
		return ValidationError("invalid tab")
	}
	switch v := params.Get("status"); v {
	case "":
	case "waiting":
		query += " AND status='sent'"
	case "draft", "sent", "completed", "declined", "voided", "expired":
		query += " AND status=?"
		args = append(args, v)
	default:
		return ValidationError("invalid status")
	}
	if q := strings.ToLower(strings.TrimSpace(params.Get("q"))); q != "" {
		q = strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(q)
		match := "%" + q + "%"
		query += ` AND (lower(title) LIKE ? ESCAPE '!' OR EXISTS (SELECT 1 FROM signers s WHERE s.envelope_id=e.id AND (lower(s.name) LIKE ? ESCAPE '!' OR lower(s.email) LIKE ? ESCAPE '!')))`
		args = append(args, match, match, match)
	}
	if cursor := params.Get("cursor"); cursor != "" {
		id, ok := strings.CutPrefix(cursor, "sr_")
		if !ok || id == "" {
			return ValidationError("invalid cursor")
		}
		query += " AND e.id<?"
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
	query += " ORDER BY e.id DESC LIMIT ?"
	args = append(args, limit+1)
	counts := map[string]int{}
	envelopes := []summary{}
	var cursor *string
	ctx := r.Context()
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		var draft, waiting, completed int
		if err := tx.QueryRowContext(ctx, `SELECT count(CASE WHEN status='draft' THEN 1 END),count(CASE WHEN status='sent' THEN 1 END),count(CASE WHEN status NOT IN ('draft','sent') THEN 1 END) FROM envelopes WHERE org_id=? AND deleted_at IS NULL`, a.OrgID).Scan(&draft, &waiting, &completed); err != nil {
			return err
		}
		counts["draft"], counts["waiting"], counts["completed"] = draft, waiting, completed
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		var page []envelope
		for rows.Next() {
			e, err := scanEnvelope(rows)
			if err != nil {
				rows.Close()
				return err
			}
			page = append(page, e)
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return err
		}
		if len(page) > limit {
			page = page[:limit]
			next := "sr_" + page[limit-1].ID
			cursor = &next
		}
		ids := make([]string, len(page))
		for i, e := range page {
			ids[i] = e.ID
		}
		signers, err := signersByEnvelope(ctx, tx, ids)
		if err != nil {
			return err
		}
		for _, e := range page {
			e.present(a, signers[e.ID])
			envelopes = append(envelopes, e.summary)
		}
		return nil
	})
	if err != nil {
		return err
	}
	httpx.JSON(w, 200, map[string]any{"counts": counts, "envelopes": envelopes, "next_cursor": cursor})
	return nil
}
