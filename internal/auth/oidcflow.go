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

var (
	errNotInvited   = errors.New("no account or pending invite for this identity")
	errUserDisabled = errors.New("account is disabled")
)

func (a *Auth) handleOIDCStart(w http.ResponseWriter, r *http.Request) {
	if a.oidc == nil || (r.PathValue("provider") != "" && r.PathValue("provider") != "oidc") {
		httpx.Error(w, http.StatusNotFound, "feature_disabled", "OIDC sign-in is not enabled")
		return
	}
	u, err := a.oidc.Begin(w, r)
	if err != nil {
		a.log.ErrorContext(r.Context(), "auth: starting OIDC sign-in", "err", err)
		http.Redirect(w, r, "/signin?error=oidc_unavailable", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, u, http.StatusFound)
}

func (a *Auth) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	noReferrer(w)
	if a.oidc == nil {
		httpx.Error(w, http.StatusNotFound, "feature_disabled", "OIDC sign-in is not enabled")
		return
	}
	ctx := r.Context()
	fail := func(code string) { http.Redirect(w, r, "/signin?error="+code, http.StatusSeeOther) }
	id, err := a.oidc.Callback(w, r)
	if err != nil {
		// oidc errors never contain codes, tokens or secrets.
		a.log.InfoContext(ctx, "auth: OIDC sign-in failed", "err", err)
		switch {
		case errors.Is(err, oidc.ErrAccessDenied):
			fail("oidc_denied")
		case errors.Is(err, oidc.ErrEmailNotAllowed):
			fail("oidc_email_not_allowed")
		default:
			fail("oidc_failed")
		}
		return
	}
	userID, err := a.signInOIDC(ctx, id)
	switch {
	case errors.Is(err, errNotInvited):
		a.log.InfoContext(ctx, "auth: OIDC sign-in refused: not invited", "issuer", id.Issuer)
		fail("not_invited")
		return
	case errors.Is(err, errUserDisabled):
		fail("account_disabled")
		return
	case err != nil:
		a.internalError(w, r, "OIDC sign-in", err)
		return
	}
	if err := a.startSession(ctx, w, r, userID, id); err != nil {
		a.internalError(w, r, "starting session", err)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// signInOIDC maps a provider identity to a user, keyed by (issuer, subject) only.
//
//   - A known identity signs in as its user (unless disabled). Pending invites to its verified
//     email are accepted.
//   - An unknown identity with a verified email that has pending invites becomes a new user
//     who joins those organisations.
//   - Otherwise, with auth.oidc.new_users = "open", it becomes a new user in a new
//     organisation of their own; with "invite" (the default) it is refused.
//
// An OIDC identity is never attached to an existing user because the emails match.
func (a *Auth) signInOIDC(ctx context.Context, id *oidc.Identity) (string, error) {
	if id == nil || id.Issuer == "" || id.Subject == "" {
		return "", errors.New("identity has no issuer or subject")
	}
	email := ""
	if id.EmailVerified {
		email, _ = normEmail(id.Email)
	}
	var userID string
	err := a.db.InTx(ctx, func(tx *store.Tx) error {
		var disabled, storedVerified bool
		var storedEmail string
		err := tx.QueryRowContext(ctx, `SELECT u.id, u.disabled_at IS NOT NULL, COALESCE(u.email, ''), u.email_verified FROM identities i
			JOIN users u ON u.id = i.user_id WHERE i.issuer = ? AND i.subject = ?`, id.Issuer, id.Subject).
			Scan(&userID, &disabled, &storedEmail, &storedVerified)
		switch {
		case err == nil:
			if disabled {
				return errUserDisabled
			}
			if email != "" {
				if email != storedEmail || !storedVerified {
					if err := lockUserEmails(ctx, tx); err != nil {
						return err
					}
					res, err := tx.ExecContext(ctx, `UPDATE users SET email=?,email_verified=TRUE WHERE id=?
						AND NOT EXISTS (SELECT 1 FROM users WHERE lower(email)=? AND id<>?)`, email, userID, email, userID)
					if err != nil {
						return err
					}
					changed, err := res.RowsAffected()
					if err != nil {
						return err
					}
					if changed == 0 {
						a.log.WarnContext(ctx, "auth: verified OIDC email already belongs to another account", "user_id", userID)
						return nil
					}
				}
				_, err = a.acceptInvitesForEmail(ctx, tx, email, userID)
			}
			return err
		case !isNoRows(err):
			return fmt.Errorf("finding identity: %w", err)
		}

		pending := 0
		if email != "" {
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM invites WHERE lower(email) = ?
				AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > ? AND `+inviteAuthority, email, a.now()).Scan(&pending); err != nil {
				return fmt.Errorf("finding invites: %w", err)
			}
		}
		if pending == 0 && !a.oidcOpen {
			return errNotInvited
		}
		name := cleanName(id.Name)
		if userID, err = a.createUser(ctx, tx, name, email, email != "", id.Issuer, id.Subject); err != nil {
			return err
		}
		if pending > 0 {
			_, err = a.acceptInvitesForEmail(ctx, tx, email, userID)
			return err
		}
		orgName := name
		if orgName == "" {
			orgName = "My organisation"
		}
		orgID, err := a.createOrg(ctx, tx, orgName)
		if err != nil {
			return err
		}
		return a.addMembership(ctx, tx, orgID, userID, "owner")
	})
	if err != nil {
		return "", err
	}
	return userID, nil
}
