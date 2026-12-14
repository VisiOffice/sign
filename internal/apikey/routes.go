package apikey

import (
	"net/http"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/store"
)

// metadata is safe to return on both create and list. Only create adds the credential.
type metadata struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Last4      string     `json:"last4"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
}

// Routes registers the organization key management routes.
func (s *Service) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/api-keys", requireManager(s.create))
	mux.HandleFunc("GET /api/api-keys", requireManager(s.list))
	mux.HandleFunc("DELETE /api/api-keys/{id}", requireManager(s.revoke))
}

func requireManager(next func(http.ResponseWriter, *http.Request, actor.Actor)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, ok := actor.From(r.Context())
		if !ok {
			httpx.Error(w, http.StatusUnauthorized, "unauthorized", "Sign in to manage API keys.")
			return
		}
		if a.Via != actor.ViaSession || a.UserID == "" || a.OrgID == "" || !a.CanManage() {
			httpx.Error(w, http.StatusForbidden, "forbidden", "An organization administrator session is required.")
			return
		}
		next(w, r, a)
	}
}

func (s *Service) create(w http.ResponseWriter, r *http.Request, a actor.Actor) {
	var body struct {
		Name      string     `json:"name"`
		ExpiresAt *time.Time `json:"expires_at"`
		Test      bool       `json:"test"`
	}
	if !httpx.ReadJSON(w, r, &body) {
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" || strings.ContainsRune(name, 0) {
		httpx.Error(w, http.StatusBadRequest, "invalid_name", "A key name is required and must not contain NUL.")
		return
	}
	now := s.now()
	if body.ExpiresAt != nil {
		expiry := body.ExpiresAt.UTC().Truncate(time.Microsecond)
		if !expiry.After(now) {
			httpx.Error(w, http.StatusBadRequest, "invalid_expiry", "Expiration must be in the future.")
			return
		}
		body.ExpiresAt = &expiry
	}
	key := generateKey(body.Test)
	m := metadata{
		ID: store.NewID(), Name: name, Prefix: key[:12], Last4: key[len(key)-4:],
		CreatedBy: a.UserID, CreatedAt: now, ExpiresAt: body.ExpiresAt,
	}
	_, err := s.db.ExecContext(r.Context(), `INSERT INTO api_keys
		(id, org_id, name, prefix, last4, hash_kind, hash, created_by, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, 'sha256', ?, ?, ?, ?)`,
		m.ID, a.OrgID, m.Name, m.Prefix, m.Last4, digest(key), m.CreatedBy, m.CreatedAt, m.ExpiresAt)
	if err != nil {
		internalError(w)
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"api_key": m, "key": key})
}

func (s *Service) list(w http.ResponseWriter, r *http.Request, a actor.Actor) {
	rows, err := s.db.QueryContext(r.Context(), `SELECT id, name, prefix, last4, created_by, created_at,
		last_used_at, revoked_at, expires_at FROM api_keys WHERE org_id = ? ORDER BY created_at DESC, id DESC`, a.OrgID)
	if err != nil {
		internalError(w)
		return
	}
	defer rows.Close()
	keys := []metadata{}
	for rows.Next() {
		var m metadata
		if err := rows.Scan(&m.ID, &m.Name, &m.Prefix, &m.Last4, &m.CreatedBy, &m.CreatedAt,
			&m.LastUsedAt, &m.RevokedAt, &m.ExpiresAt); err != nil {
			internalError(w)
			return
		}
		keys = append(keys, m)
	}
	if rows.Err() != nil {
		internalError(w)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"api_keys": keys})
}

func (s *Service) revoke(w http.ResponseWriter, r *http.Request, a actor.Actor) {
	res, err := s.db.ExecContext(r.Context(), `UPDATE api_keys SET revoked_at = COALESCE(revoked_at, ?)
		WHERE org_id = ? AND id = ?`, s.now(), a.OrgID, r.PathValue("id"))
	if err != nil {
		internalError(w)
		return
	}
	n, err := res.RowsAffected()
	if err != nil {
		internalError(w)
		return
	}
	if n == 0 {
		httpx.Error(w, http.StatusNotFound, "not_found", "API key not found.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
