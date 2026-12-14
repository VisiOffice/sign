package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/auth/oidc"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/store"
)

// Session cookie names. The __Host- prefix pins the cookie to this host, path / and Secure; a
// plain name is used only when base_url is http://localhost or http://127.0.0.1.
const (
	sessionCookieSecure = "__Host-visisign-session"
	sessionCookiePlain  = "visisign-session"
)

// principal is the signed-in caller of a request.
type principal struct {
	sessionID string // hex SHA-256 of the cookie token
	userID    string
	orgID     string // empty when the user belongs to no organisation
	role      string
}

func (a *Auth) sessionCookieName() string {
	if a.secure {
		return sessionCookieSecure
	}
	return sessionCookiePlain
}

// cookie builds a cookie with the attributes every auth cookie shares.
func (a *Auth) cookie(name, value string, maxAge time.Duration) *http.Cookie {
	c := &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   a.secure,
		SameSite: http.SameSiteLaxMode,
	}
	if maxAge > 0 {
		c.MaxAge = int(maxAge.Seconds())
		c.Expires = a.now().Add(maxAge)
	} else {
		c.MaxAge = -1
	}
	return c
}

// startSession creates a session for userID, sets its cookie and ends any session the
// request already carried (no session fixation).
func (a *Auth) startSession(ctx context.Context, w http.ResponseWriter, r *http.Request, userID string, identity *oidc.Identity) error {
	if c, err := r.Cookie(a.sessionCookieName()); err == nil && validToken(c.Value) {
		_, _ = a.db.ExecContext(ctx, "DELETE FROM sessions WHERE id = ?", hashToken(c.Value))
	}
	token, id := newToken()
	now := a.now()
	ua := r.UserAgent()
	if len(ua) > 512 {
		ua = ua[:512]
	}
	var issuer, subject, sid *string
	if identity != nil {
		issuer, subject = &identity.Issuer, &identity.Subject
		if identity.SessionID != "" {
			sid = &identity.SessionID
		}
	}
	if _, err := a.db.ExecContext(ctx,
		`INSERT INTO sessions (id, user_id, created_at, last_seen_at, expires_at, ip, user_agent,
		                       oidc_issuer, oidc_subject, oidc_sid)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, userID, now, now, now.Add(a.absolute), clientIP(r), ua, issuer, subject, sid); err != nil {
		return fmt.Errorf("creating session: %w", err)
	}
	http.SetCookie(w, a.cookie(a.sessionCookieName(), token, a.absolute))
	a.purgeExpired(ctx)
	return nil
}

// session returns the signed-in caller, or nil when the request has no valid session.
// Expired sessions are deleted; last_seen_at is refreshed at most once a minute.
func (a *Auth) session(ctx context.Context, r *http.Request) (*principal, error) {
	c, err := r.Cookie(a.sessionCookieName())
	if err != nil || !validToken(c.Value) {
		return nil, nil
	}
	id := hashToken(c.Value)
	var (
		userID            string
		lastSeen, expires time.Time
		disabled          sql.NullTime
	)
	err = a.db.QueryRowContext(ctx,
		`SELECT s.user_id, s.last_seen_at, s.expires_at, u.disabled_at
		 FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?`, id).
		Scan(&userID, &lastSeen, &expires, &disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading session: %w", err)
	}
	now := a.now()
	if !now.Before(expires) || now.Sub(lastSeen) > a.idle || disabled.Valid {
		if _, err := a.db.ExecContext(ctx, "DELETE FROM sessions WHERE id = ?", id); err != nil {
			return nil, fmt.Errorf("deleting expired session: %w", err)
		}
		return nil, nil
	}
	if now.Sub(lastSeen) >= touchEvery {
		if _, err := a.db.ExecContext(ctx, "UPDATE sessions SET last_seen_at = ? WHERE id = ?", now, id); err != nil {
			return nil, fmt.Errorf("touching session: %w", err)
		}
	}
	p := &principal{sessionID: id, userID: userID}
	err = a.db.QueryRowContext(ctx,
		`SELECT org_id, role FROM memberships WHERE user_id = ? ORDER BY created_at, org_id LIMIT 1`, userID).
		Scan(&p.orgID, &p.role)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("reading membership: %w", err)
	}
	return p, nil
}

// purgeExpired deletes expired sessions, challenges and links, at most once an hour.
func (a *Auth) purgeExpired(ctx context.Context) {
	a.purgeMu.Lock()
	now := a.now()
	if now.Sub(a.lastPurge) < time.Hour {
		a.purgeMu.Unlock()
		return
	}
	a.lastPurge = now
	a.purgeMu.Unlock()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{"DELETE FROM sessions WHERE expires_at <= ? OR last_seen_at < ?", []any{now, now.Add(-a.idle)}},
		{"DELETE FROM oidc_logout_tokens WHERE expires_at <= ?", []any{now}},
		{"DELETE FROM webauthn_challenges WHERE expires_at <= ?", []any{now}},
		{"DELETE FROM sign_in_links WHERE expires_at <= ?", []any{now}},
	} {
		if _, err := a.db.ExecContext(ctx, q.sql, q.args...); err != nil {
			a.log.WarnContext(ctx, "auth: purging expired rows", "err", err)
		}
	}
}

// RequireSession lets a request through only with a valid session of a user who belongs to an
// organisation, and sets actor.Actor (user, current organisation, role) on its context. Without
// one it answers 401 JSON on /api/ paths and redirects to /signin elsewhere. State-changing
// requests must also pass the CSRF origin check.
//
// The current organisation is the user's oldest membership until an organisation switcher
// exists.
func (a *Auth) RequireSession(next http.Handler) http.Handler {
	return a.csrf(a.withPrincipal(true, func(w http.ResponseWriter, r *http.Request, _ *principal) {
		next.ServeHTTP(w, r)
	}))
}

// withPrincipal runs fn with the signed-in caller. With needOrg, a user without a membership
// gets 403. The actor is set on the request context whenever the user has an organisation.
func (a *Auth) withPrincipal(needOrg bool, fn func(http.ResponseWriter, *http.Request, *principal)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := a.session(r.Context(), r)
		if err != nil {
			a.internalError(w, r, "reading session", err)
			return
		}
		if p == nil {
			a.unauthorized(w, r)
			return
		}
		if p.orgID == "" && needOrg {
			httpx.Error(w, http.StatusForbidden, "no_organisation", "you are not a member of any organisation")
			return
		}
		if p.orgID != "" {
			r = r.WithContext(actor.With(r.Context(), actor.Actor{
				UserID: p.userID, OrgID: p.orgID, Role: p.role, Via: actor.ViaSession,
			}))
		}
		fn(w, r, p)
	})
}

func (a *Auth) unauthorized(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		httpx.Error(w, http.StatusUnauthorized, "unauthorized", "sign in to continue")
		return
	}
	http.Redirect(w, r, "/signin", http.StatusSeeOther)
}

// csrf rejects cross-site state-changing requests. A request that carries a session cookie
// must prove it comes from our own pages: an Origin header equal to base_url's origin, or
// (when a browser sends no Origin) Sec-Fetch-Site: same-origin. Without a session cookie, a
// request that names a different origin or a cross-site fetch is still refused (sign-in CSRF).
func (a *Auth) csrf(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		origin := r.Header.Get("Origin")
		site := r.Header.Get("Sec-Fetch-Site")
		ok := true
		switch {
		case origin != "":
			ok = origin == a.origin
		case site != "":
			ok = site == "same-origin"
		default:
			_, err := r.Cookie(a.sessionCookieName())
			ok = err != nil // no proof of origin: allowed only without a session cookie
		}
		if !ok {
			httpx.Error(w, http.StatusForbidden, "csrf", "cross-site request refused")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *Auth) handleSignOut(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(a.sessionCookieName()); err == nil && validToken(c.Value) {
		if _, err := a.db.ExecContext(r.Context(), "DELETE FROM sessions WHERE id = ?", hashToken(c.Value)); err != nil {
			a.internalError(w, r, "signing out", err)
			return
		}
	}
	http.SetCookie(w, a.cookie(a.sessionCookieName(), "", 0))
	httpx.JSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// revokeUser ends every session of a user.
func revokeSessions(ctx context.Context, q store.Querier, userID string) error {
	if _, err := q.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ?", userID); err != nil {
		return fmt.Errorf("revoking sessions: %w", err)
	}
	return nil
}
