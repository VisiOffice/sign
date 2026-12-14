package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/VisiOffice/sign/internal/auth/oidc"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/store"
)

const backchannelLogoutPath = "/auth/oidc/backchannel-logout"

var errLogoutInactive = errors.New("logout token already used or expired")

func (a *Auth) handleBackchannelLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if a.oidc == nil {
		httpx.Error(w, http.StatusNotImplemented, "feature_disabled", "OIDC sign-in is not enabled")
		return
	}
	invalid := func() { httpx.Error(w, http.StatusBadRequest, "invalid_request", "invalid logout request") }
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		invalid()
		return
	}
	values := r.PostForm["logout_token"]
	if len(values) != 1 || values[0] == "" {
		invalid()
		return
	}
	token, err := a.oidc.VerifyLogoutToken(r.Context(), values[0])
	if err != nil {
		invalid()
		return
	}
	if err := a.revokeOIDCSessions(r.Context(), token); err != nil {
		if errors.Is(err, errLogoutInactive) {
			invalid()
			return
		}
		a.internalError(w, r, "processing OIDC logout", err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (a *Auth) revokeOIDCSessions(ctx context.Context, token *oidc.LogoutToken) error {
	return a.db.InTx(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM oidc_logout_tokens WHERE expires_at <= ?", a.now()); err != nil {
			return fmt.Errorf("purging expired logout tokens: %w", err)
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO oidc_logout_tokens (issuer, jti_hash, expires_at)
			VALUES (?, ?, ?) ON CONFLICT (issuer, jti_hash) DO NOTHING`, token.Issuer, hashToken(token.ID), token.ExpiresAt)
		if err != nil {
			return fmt.Errorf("recording logout token: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("checking logout token use: %w", err)
		}
		if n == 0 || !a.now().Before(token.ExpiresAt) {
			return errLogoutInactive
		}
		if token.SessionID != "" {
			_, err = tx.ExecContext(ctx, "DELETE FROM sessions WHERE oidc_issuer = ? AND oidc_sid = ?", token.Issuer, token.SessionID)
		} else {
			_, err = tx.ExecContext(ctx, "DELETE FROM sessions WHERE oidc_issuer = ? AND oidc_subject = ?", token.Issuer, token.Subject)
		}
		if err != nil {
			return fmt.Errorf("revoking OIDC sessions: %w", err)
		}
		return nil
	})
}
