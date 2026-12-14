package auth

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/store"
)

// mailTimeout bounds one background send.
const mailTimeout = time.Minute

// handleEmailLink answers the same whether or not an account exists. The lookup, the link and
// the email all happen in the background, so neither the answer nor its timing tells an
// enumerating caller anything. Requests are rate limited per address and per client IP.
func (a *Auth) handleEmailLink(w http.ResponseWriter, r *http.Request) {
	if !a.builtin || !a.emailEnabled {
		httpx.Error(w, http.StatusNotFound, "feature_disabled", "emailed sign-in links are not enabled")
		return
	}
	var req struct {
		Email string `json:"email"`
	}
	if !httpx.ReadJSON(w, r, &req) {
		return
	}
	email, ok := normEmail(req.Email)
	if !ok {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "a valid email is required")
		return
	}
	now := a.now()
	if !a.ipLimit.allow("ip:"+clientIP(r), now) || !a.emailLimit.allow("email:"+email, now) {
		w.Header().Set("Retry-After", "900")
		httpx.Error(w, http.StatusTooManyRequests, "rate_limited", "too many requests: try again later")
		return
	}
	a.sendAsync(func(ctx context.Context) error {
		userID, err := builtinUserByEmail(ctx, a.db, email)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		return a.queueSignInLink(ctx, userID, email)
	})
	httpx.JSON(w, http.StatusOK, map[string]bool{"sent": true})
}

// sendAsync runs fn in the background, detached from the request. Errors are logged without
// the link.
func (a *Auth) sendAsync(fn func(ctx context.Context) error) {
	a.pending.Add(1)
	go func() {
		defer a.pending.Done()
		ctx, cancel := context.WithTimeout(context.Background(), mailTimeout)
		defer cancel()
		if err := fn(ctx); err != nil {
			a.log.Error("auth: sending email", "err", err)
		}
	}()
}

// handleLink previews an emailed or CLI sign-in link and consumes it on confirmation.
func (a *Auth) handleLink(w http.ResponseWriter, r *http.Request) {
	noReferrer(w)
	ctx := r.Context()
	token := r.URL.Query().Get("token")
	if !validToken(token) {
		http.Redirect(w, r, "/signin?error=link_invalid", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost {
		var account string
		err := a.db.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(u.email,''),NULLIF(u.display_name,''),u.id) FROM sign_in_links l
			JOIN users u ON u.id=l.user_id WHERE l.token_hash=? AND l.used_at IS NULL AND l.expires_at>? AND u.disabled_at IS NULL`, hashToken(token), a.now()).Scan(&account)
		if isNoRows(err) {
			http.Redirect(w, r, "/signin?error=link_invalid", http.StatusSeeOther)
			return
		}
		if err != nil {
			a.internalError(w, r, "reading sign-in link", err)
			return
		}
		confirmPage(w, "Sign in to VisiSign", account)
		return
	}
	var userID string
	err := a.db.QueryRowContext(ctx,
		`UPDATE sign_in_links SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
		 AND user_id IN (SELECT id FROM users WHERE disabled_at IS NULL)
		 RETURNING user_id`, a.now(), hashToken(token), a.now()).Scan(&userID)
	if err != nil || userID == "" {
		if err != nil && !isNoRows(err) {
			a.internalError(w, r, "using sign-in link", err)
			return
		}
		http.Redirect(w, r, "/signin?error=link_invalid", http.StatusSeeOther)
		return
	}
	if err := a.startSession(ctx, w, r, userID, nil); err != nil {
		a.internalError(w, r, "starting session", err)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// limiter is a fixed-window counter per key, in memory: limits are per process and reset on
// restart. That is enough to stop one client hammering one instance.
type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string]*window
}

type window struct {
	start time.Time
	n     int
}

func newLimiter(max int, per time.Duration) *limiter {
	return &limiter{max: max, window: per, hits: map[string]*window{}}
}

func (l *limiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.hits) > 10000 {
		for k, w := range l.hits {
			if now.Sub(w.start) >= l.window {
				delete(l.hits, k)
			}
		}
	}
	w := l.hits[key]
	if w == nil || now.Sub(w.start) >= l.window {
		w = &window{start: now}
		l.hits[key] = w
	}
	w.n++
	return w.n <= l.max
}
