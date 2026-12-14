package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
)

var errInviteGone = errors.New("invite is invalid, expired or already used")

// memberJSON is an invited member as the web app sees it (types.ts Member).
type memberJSON struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Email    string    `json:"email"`
	Role     string    `json:"role"`
	Status   string    `json:"status"`
	JoinedAt time.Time `json:"joined_at"`
}

type inviteJSON struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Email     string    `json:"email"`
	Role      string    `json:"role"`
	Status    string    `json:"status"` // pending or expired
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Operator-issued setup and import invites have no inviting member. All other
// grants depend on the inviter's current membership, including at consumption.
const inviteAuthority = `(operator_issued OR EXISTS (
 SELECT 1 FROM memberships m JOIN users inviter ON inviter.id=m.user_id
 WHERE m.org_id=invites.org_id AND m.user_id=invites.invited_by AND inviter.disabled_at IS NULL
 AND ((invites.role='member' AND m.role IN ('owner','admin')) OR (invites.role='admin' AND m.role='owner'))))`

func (a *Auth) insertInviteID(ctx context.Context, q store.Querier, orgID, email, name, role, tokenHash, invitedBy string) (string, error) {
	id := store.NewID()
	now := a.now()
	var th, by any
	if tokenHash != "" {
		th = tokenHash
	}
	if invitedBy != "" {
		by = invitedBy
	}
	if _, err := q.ExecContext(ctx,
		`INSERT INTO invites (id, org_id, email, name, role, token_hash, invited_by, operator_issued, created_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, orgID, email, name, role, th, by, invitedBy == "", now, now.Add(inviteTTL)); err != nil {
		return "", fmt.Errorf("creating invite: %w", err)
	}
	return id, nil
}

func (a *Auth) handleInviteCreate(w http.ResponseWriter, r *http.Request, p *principal) {
	act, _ := actor.From(r.Context())
	if !act.CanManage() {
		httpx.Error(w, http.StatusForbidden, "forbidden", "only owners and admins can invite people")
		return
	}
	var req struct {
		Email string `json:"email"`
		Name  string `json:"name"`
		Role  string `json:"role"`
	}
	if !httpx.ReadJSON(w, r, &req) {
		return
	}
	email, ok := normEmail(req.Email)
	if !ok {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "a valid email is required")
		return
	}
	if req.Role == "" {
		req.Role = "member"
	}
	if req.Role != "admin" && req.Role != "member" {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "role must be admin or member")
		return
	}
	if req.Role == "admin" && act.Role != "owner" {
		httpx.Error(w, http.StatusForbidden, "forbidden", "only owners can invite admins")
		return
	}
	name := cleanName(req.Name)
	ctx := r.Context()
	var token, hash string
	if !a.emailEnabled {
		token, hash = newToken()
	}
	var (
		id      string
		orgName string
	)
	err := a.db.InTx(ctx, func(tx *store.Tx) error {
		if err := tx.QueryRowContext(ctx, "SELECT name FROM organizations WHERE id = ?", act.OrgID).Scan(&orgName); err != nil {
			return err
		}
		// A new invite replaces any pending one to the same address.
		if _, err := tx.ExecContext(ctx,
			`UPDATE invites SET revoked_at = ? WHERE org_id = ? AND lower(email) = ?
			 AND accepted_at IS NULL AND revoked_at IS NULL`, a.now(), act.OrgID, email); err != nil {
			return err
		}
		var err error
		id, err = a.insertInviteID(ctx, tx, act.OrgID, email, name, req.Role, hash, p.userID)
		if err != nil || !a.emailEnabled {
			return err
		}
		msg, err := InviteMail(a.baseURL, id, orgName, req.Role, mail.Address{Name: name, Email: email}, a.now().Add(inviteTTL))
		if err != nil {
			return err
		}
		_, err = mail.Enqueue(ctx, tx, msg)
		return err
	})
	if err != nil {
		a.internalError(w, r, "creating invite", err)
		return
	}
	res := map[string]any{
		"member": memberJSON{ID: id, Name: name, Email: email, Role: req.Role, Status: "invited", JoinedAt: a.now()},
	}
	res["emailed"] = a.emailEnabled
	if !a.emailEnabled {
		res["invite_url"] = a.baseURL + "/auth/invite?token=" + token
	}
	httpx.JSON(w, http.StatusCreated, res)
}

func (a *Auth) handleInviteList(w http.ResponseWriter, r *http.Request, _ *principal) {
	act, _ := actor.From(r.Context())
	if !act.CanManage() {
		httpx.Error(w, http.StatusForbidden, "forbidden", "only owners and admins can see invites")
		return
	}
	rows, err := a.db.QueryContext(r.Context(),
		`SELECT id, name, email, role, created_at, expires_at FROM invites
		 WHERE org_id = ? AND accepted_at IS NULL AND revoked_at IS NULL ORDER BY created_at, id`, act.OrgID)
	if err != nil {
		a.internalError(w, r, "listing invites", err)
		return
	}
	defer rows.Close()
	out := []inviteJSON{}
	now := a.now()
	for rows.Next() {
		var in inviteJSON
		if err := rows.Scan(&in.ID, &in.Name, &in.Email, &in.Role, &in.CreatedAt, &in.ExpiresAt); err != nil {
			a.internalError(w, r, "listing invites", err)
			return
		}
		in.Status = "pending"
		if !now.Before(in.ExpiresAt) {
			in.Status = "expired"
		}
		out = append(out, in)
	}
	if err := rows.Err(); err != nil {
		a.internalError(w, r, "listing invites", err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"invites": out})
}

func (a *Auth) handleInviteRevoke(w http.ResponseWriter, r *http.Request, _ *principal) {
	act, _ := actor.From(r.Context())
	if !act.CanManage() {
		httpx.Error(w, http.StatusForbidden, "forbidden", "only owners and admins can revoke invites")
		return
	}
	res, err := a.db.ExecContext(r.Context(),
		`UPDATE invites SET revoked_at = ? WHERE id = ? AND org_id = ? AND accepted_at IS NULL AND revoked_at IS NULL`,
		a.now(), r.PathValue("id"), act.OrgID)
	if err != nil {
		a.internalError(w, r, "revoking invite", err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		httpx.Error(w, http.StatusNotFound, "not_found", "no pending invite with that id")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// acceptInvite adds the membership and marks the invite used, once.
func (a *Auth) acceptInvite(ctx context.Context, tx *store.Tx, inviteID, orgID, role, userID, tokenHash string) error {
	query := `UPDATE invites SET accepted_at = ?, accepted_by = ? WHERE id = ? AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at>? AND ` + inviteAuthority
	args := []any{a.now(), userID, inviteID, a.now()}
	if tokenHash != "" {
		query += " AND token_hash=?"
		args = append(args, tokenHash)
	}
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("accepting invite: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errInviteGone
	}
	return a.addMembership(ctx, tx, orgID, userID, role)
}

// acceptInvitesForEmail accepts every pending invite to a verified email address for userID.
func (a *Auth) acceptInvitesForEmail(ctx context.Context, tx *store.Tx, email, userID string) (int, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT id, org_id, role FROM invites WHERE lower(email) = ? AND accepted_at IS NULL
		 AND revoked_at IS NULL AND expires_at > ? AND `+inviteAuthority+` ORDER BY created_at, id`, email, a.now())
	if err != nil {
		return 0, fmt.Errorf("finding invites: %w", err)
	}
	type inv struct{ id, org, role string }
	var list []inv
	for rows.Next() {
		var i inv
		if err := rows.Scan(&i.id, &i.org, &i.role); err != nil {
			rows.Close()
			return 0, fmt.Errorf("finding invites: %w", err)
		}
		list = append(list, i)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("finding invites: %w", err)
	}
	for _, i := range list {
		if err := a.acceptInvite(ctx, tx, i.id, i.org, i.role, userID, ""); err != nil {
			return 0, err
		}
	}
	return len(list), nil
}

// handleInviteAccept displays the invitation and accepts it on confirmation.
func (a *Auth) handleInviteAccept(w http.ResponseWriter, r *http.Request) {
	noReferrer(w)
	ctx := r.Context()
	token := r.URL.Query().Get("token")
	fail := func(code string) { http.Redirect(w, r, "/signin?error="+url.QueryEscape(code), http.StatusSeeOther) }
	if !validToken(token) {
		fail("invite_invalid")
		return
	}
	var inv struct {
		id, org, email, name, role, orgName string
		emailed                             bool
	}
	err := a.db.QueryRowContext(ctx,
		`SELECT id, org_id, email, name, role, emailed, (SELECT name FROM organizations WHERE id=invites.org_id)
		 FROM invites WHERE token_hash = ? AND accepted_at IS NULL
		 AND revoked_at IS NULL AND expires_at > ? AND `+inviteAuthority, hashToken(token), a.now()).
		Scan(&inv.id, &inv.org, &inv.email, &inv.name, &inv.role, &inv.emailed, &inv.orgName)
	if errors.Is(err, sql.ErrNoRows) {
		fail("invite_invalid")
		return
	}
	if err != nil {
		a.internalError(w, r, "reading invite", err)
		return
	}
	email, _ := normEmail(inv.email)

	p, err := a.session(ctx, r)
	if err != nil {
		a.internalError(w, r, "reading session", err)
		return
	}
	if r.Method != http.MethodPost {
		if p == nil && a.builtin {
			exists, err := accountExists(ctx, a.db, email)
			if err != nil {
				a.internalError(w, r, "checking invited account", err)
				return
			}
			if exists {
				http.Redirect(w, r, "/signin?invite=1", http.StatusSeeOther)
				return
			}
		}
		confirmPage(w, "Join "+inv.orgName, email)
		return
	}
	if p == nil && !a.builtin {
		if a.oidc != nil {
			http.Redirect(w, r, "/auth/oidc/start", http.StatusSeeOther)
			return
		}
		fail("invite_invalid")
		return
	}
	var userID string
	err = a.db.InTx(ctx, func(tx *store.Tx) error {
		if p != nil {
			var (
				uemail   sql.NullString
				verified bool
			)
			if err := tx.QueryRowContext(ctx, "SELECT email, email_verified FROM users WHERE id = ?", p.userID).
				Scan(&uemail, &verified); err != nil {
				return err
			}
			if e, _ := normEmail(uemail.String); !verified || e != email {
				return errWrongAccount
			}
			userID = p.userID
		} else {
			if err := lockUserEmails(ctx, tx); err != nil {
				return err
			}
			exists, err := accountExists(ctx, tx, email)
			if err != nil {
				return err
			}
			if exists {
				return errSignInRequired
			}
			userID, err = a.createUser(ctx, tx, inv.name, email, inv.emailed, BuiltinIssuer, "")
			if err != nil {
				return err
			}
		}
		return a.acceptInvite(ctx, tx, inv.id, inv.org, inv.role, userID, hashToken(token))
	})
	switch {
	case errors.Is(err, errSignInRequired):
		http.Redirect(w, r, "/signin?invite=1", http.StatusSeeOther)
		return
	case errors.Is(err, errWrongAccount):
		fail("invite_other_account")
		return
	case errors.Is(err, errInviteGone):
		fail("invite_invalid")
		return
	case err != nil:
		a.internalError(w, r, "accepting invite", err)
		return
	}
	if p == nil {
		if err := a.startSession(ctx, w, r, userID, nil); err != nil {
			a.internalError(w, r, "starting session", err)
			return
		}
	}
	a.log.InfoContext(ctx, "invite accepted", "org_id", inv.org, "user_id", userID)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

var errWrongAccount = errors.New("signed in as a different account")

var errSignInRequired = errors.New("existing account requires sign-in")

func accountExists(ctx context.Context, q store.Querier, email string) (bool, error) {
	var exists bool
	err := q.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM users WHERE lower(email)=?)", email).Scan(&exists)
	return exists, err
}
