package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/store"
)

var (
	errSetupDone  = errors.New("setup is already complete")
	errSetupToken = errors.New("setup link is invalid or expired")
)

// setupRequired reports whether this is a fresh install: no users and no organisations.
func (a *Auth) setupRequired(ctx context.Context) (bool, error) {
	var n int
	err := a.db.QueryRowContext(ctx,
		"SELECT (SELECT COUNT(*) FROM users) + (SELECT COUNT(*) FROM organizations)").Scan(&n)
	if err != nil {
		return false, fmt.Errorf("counting users: %w", err)
	}
	return n == 0, nil
}

// Start runs at server startup. On a fresh install (no users) it replaces any earlier setup
// token with a new one-time token, valid for 24 hours, and logs the setup URL.
func (a *Auth) Start(ctx context.Context) error {
	fresh, err := a.setupRequired(ctx)
	if err != nil || !fresh {
		return err
	}
	token, hash := newToken()
	now := a.now()
	err = a.db.InTx(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM setup_tokens"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			"INSERT INTO setup_tokens (id, created_at, expires_at) VALUES (?, ?, ?)", hash, now, now.Add(setupTTL))
		return err
	})
	if err != nil {
		return fmt.Errorf("creating setup token: %w", err)
	}
	// This is the one place a token is ever logged. On a fresh install nobody can sign in yet,
	// and the operator, who reads the server log, needs this link to create the first admin.
	// The token is single use, expires in 24 hours and stops working once setup is done.
	a.log.InfoContext(ctx, "first-run setup: open this link to create the first admin account (valid 24h, single use)",
		"url", a.baseURL+"/setup?token="+url.QueryEscape(token))
	return nil
}

type setupRequest struct {
	Token       string `json:"token"`
	Name        string `json:"name"`         // web client
	DisplayName string `json:"display_name"` // work order
	Email       string `json:"email"`
	OrgName     string `json:"org_name"`
}

// handleSetup creates the first user, their organisation and an owner membership, consumes the
// setup token and signs them in. When built-in accounts are off (OIDC only), it creates the
// organisation and an owner invite for the email instead: the first OIDC sign-in with that
// verified email becomes the owner.
func (a *Auth) handleSetup(w http.ResponseWriter, r *http.Request) {
	var req setupRequest
	if !httpx.ReadJSON(w, r, &req) {
		return
	}
	name := cleanName(req.DisplayName)
	if name == "" {
		name = cleanName(req.Name)
	}
	email, ok := normEmail(req.Email)
	org := cleanName(req.OrgName)
	if org == "" {
		org = name
	}
	if name == "" || !ok {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "name and a valid email are required")
		return
	}
	ctx := r.Context()
	var userID, orgID string
	err := a.db.InTx(ctx, func(tx *store.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx,
			"SELECT (SELECT COUNT(*) FROM users) + (SELECT COUNT(*) FROM organizations)").Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return errSetupDone
		}
		if !validToken(req.Token) {
			return errSetupToken
		}
		res, err := tx.ExecContext(ctx,
			"UPDATE setup_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?",
			a.now(), hashToken(req.Token), a.now())
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return errSetupToken
		}
		if orgID, err = a.createOrg(ctx, tx, org); err != nil {
			return err
		}
		if !a.builtin {
			return a.insertInvite(ctx, tx, orgID, email, name, "owner", "", "")
		}
		// The operator typed this address on the setup page of their own install: treat it as
		// verified so emailed sign-in links work for them.
		if userID, err = a.createUser(ctx, tx, name, email, true, BuiltinIssuer, ""); err != nil {
			return err
		}
		return a.addMembership(ctx, tx, orgID, userID, "owner")
	})
	switch {
	case errors.Is(err, errSetupDone):
		httpx.Error(w, http.StatusConflict, "setup_complete", "setup is already complete")
		return
	case errors.Is(err, errSetupToken):
		httpx.Error(w, http.StatusForbidden, "invalid_token", errSetupToken.Error())
		return
	case err != nil:
		a.internalError(w, r, "running setup", err)
		return
	}
	a.log.InfoContext(ctx, "first-run setup complete", "org_id", orgID, "user_id", userID)
	if !a.builtin {
		httpx.JSON(w, http.StatusOK, map[string]any{
			"user":         nil,
			"organisation": orgJSON{ID: orgID, Name: org},
			"next":         "/auth/oidc/start",
		})
		return
	}
	if err := a.startSession(ctx, w, r, userID, nil); err != nil {
		a.internalError(w, r, "starting session", err)
		return
	}
	me, err := a.meFor(ctx, userID)
	if err != nil {
		a.internalError(w, r, "reading user", err)
		return
	}
	httpx.JSON(w, http.StatusOK, me)
}
