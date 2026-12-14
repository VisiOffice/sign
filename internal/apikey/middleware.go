package apikey

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/httpx"
)

// RequireAPIKey authenticates one Authorization bearer credential and supplies its actor to next.
func (s *Service) RequireAPIKey(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := bearerKey(r.Header.Values("Authorization"))
		if key == "" {
			unauthorized(w)
			return
		}

		ctx := r.Context()
		now := s.now()
		var a actor.Actor
		var lastUsed *time.Time
		// Native keys and keys imported from the previous system are both stored as the
		// SHA-256 of the whole bearer value, so one exact-match lookup serves both.
		err := s.db.QueryRowContext(ctx, `SELECT id, org_id, last_used_at FROM api_keys
			WHERE hash_kind = 'sha256' AND hash = ? AND revoked_at IS NULL
			  AND (expires_at IS NULL OR expires_at > ?)`, digest(key), now).
			Scan(&a.KeyID, &a.OrgID, &lastUsed)
		if errors.Is(err, sql.ErrNoRows) {
			unauthorized(w)
			return
		}
		if err != nil {
			internalError(w)
			return
		}
		cutoff := now.Add(-time.Minute)
		if lastUsed == nil || !lastUsed.After(cutoff) {
			// Recheck in SQL so concurrent callers cannot both advance the timestamp.
			_, err := s.db.ExecContext(ctx, `UPDATE api_keys SET last_used_at = ?
				WHERE id = ? AND revoked_at IS NULL AND (last_used_at IS NULL OR last_used_at <= ?)`,
				now, a.KeyID, cutoff)
			if err != nil {
				internalError(w)
				return
			}
		}
		a.Via = actor.ViaAPIKey
		a.Role = "admin"
		next.ServeHTTP(w, r.WithContext(actor.With(ctx, a)))
	})
}

// bearerKey returns the credential of a single "Bearer" Authorization header when it has the
// shape of a key: a native vsk_live_/vsk_test_ key (base62), or a key imported from the
// previous system (vsk_ followed by 48 hexadecimal digits). Anything else is "".
func bearerKey(values []string) string {
	if len(values) != 1 {
		return ""
	}
	scheme, token, ok := strings.Cut(strings.Trim(values[0], " \t"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	token = strings.TrimLeft(token, " ")
	if legacyKey(token) {
		return token
	}
	payload, ok := strings.CutPrefix(token, livePrefix)
	if !ok {
		payload, ok = strings.CutPrefix(token, testPrefix)
	}
	if !ok || len(payload) == 0 {
		return ""
	}
	for i := range len(payload) {
		c := payload[i]
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
			return ""
		}
	}
	return token
}

// legacyPrefix starts keys issued by the previous system: vsk_ and 24 random bytes in hex.
// Their importer stores the SHA-256 of the whole value with hash_kind 'sha256'.
const legacyPrefix = "vsk_"

func legacyKey(token string) bool {
	payload, ok := strings.CutPrefix(token, legacyPrefix)
	if !ok || len(payload) != 48 {
		return false
	}
	for i := range len(payload) {
		c := payload[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	httpx.Error(w, http.StatusUnauthorized, "unauthorized", "A valid API key is required.")
}

func internalError(w http.ResponseWriter) {
	httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not access API keys.")
}
