package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/store"
)

// UserInfo describes a user for the `visisign user` commands.
type UserInfo struct {
	ID            string
	Name          string
	Email         string
	EmailVerified bool
	Issuer        string
	Subject       string
	Orgs          []OrgRole
	Passkeys      int
	Sessions      int
	CreatedAt     time.Time
	Disabled      bool
}

// OrgRole is one membership.
type OrgRole struct {
	OrgID   string
	OrgName string
	Role    string
}

// CreateUser creates a built-in account and returns it with a one-time sign-in link (valid 24
// hours) for the operator to pass on. The email is treated as verified: the operator vouches
// for it.
//
// org names the organisation to join, by id, slug or exact name: an existing one is joined as
// admin, otherwise it is created with the user as owner. With org empty, the user joins the
// only organisation as admin, or, on an install with none, a new one named after them as owner.
func (a *Auth) CreateUser(ctx context.Context, email, name, org string) (UserInfo, string, error) {
	email, ok := normEmail(email)
	if !ok {
		return UserInfo{}, "", errors.New("a valid --email is required")
	}
	name = cleanName(name)
	if name == "" {
		return UserInfo{}, "", errors.New("--name is required")
	}
	org = cleanName(org)
	var userID, link string
	err := a.db.InTx(ctx, func(tx *store.Tx) error {
		orgID, role, err := a.cliOrg(ctx, tx, org, name)
		if err != nil {
			return err
		}
		if userID, err = a.createUser(ctx, tx, name, email, true, BuiltinIssuer, ""); err != nil {
			return err
		}
		if err := a.addMembership(ctx, tx, orgID, userID, role); err != nil {
			return err
		}
		link, err = a.newSignInLink(ctx, tx, userID, cliLinkTTL)
		return err
	})
	if err != nil {
		return UserInfo{}, "", err
	}
	u, err := a.userInfo(ctx, userID)
	return u, link, err
}

// cliOrg picks or creates the organisation for CreateUser.
func (a *Auth) cliOrg(ctx context.Context, tx *store.Tx, org, userName string) (id, role string, err error) {
	if org != "" {
		err = tx.QueryRowContext(ctx,
			"SELECT id FROM organizations WHERE id = ? OR slug = ? OR name = ? ORDER BY created_at LIMIT 1",
			org, org, org).Scan(&id)
		if err == nil {
			return id, "admin", nil
		}
		if !isNoRows(err) {
			return "", "", fmt.Errorf("finding organisation: %w", err)
		}
		id, err = a.createOrg(ctx, tx, org)
		return id, "owner", err
	}
	rows, err := tx.QueryContext(ctx, "SELECT id FROM organizations ORDER BY created_at LIMIT 2")
	if err != nil {
		return "", "", fmt.Errorf("listing organisations: %w", err)
	}
	var ids []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			rows.Close()
			return "", "", err
		}
		ids = append(ids, s)
	}
	rows.Close()
	switch len(ids) {
	case 0:
		id, err = a.createOrg(ctx, tx, userName)
		return id, "owner", err
	case 1:
		return ids[0], "admin", nil
	default:
		return "", "", errors.New("there are several organisations: choose one with --org")
	}
}

// ResetUser recovers a locked-out account: it ends all its sessions, removes all its passkeys
// and unused sign-in links, and returns a new one-time sign-in link (valid 24 hours). who is a
// user id or an email address; an email must match exactly one user.
func (a *Auth) ResetUser(ctx context.Context, who string) (UserInfo, string, error) {
	userID, err := a.findUser(ctx, who)
	if err != nil {
		return UserInfo{}, "", err
	}
	var link string
	err = a.db.InTx(ctx, func(tx *store.Tx) error {
		if err := revokeSessions(ctx, tx, userID); err != nil {
			return err
		}
		for _, q := range []string{
			"DELETE FROM passkeys WHERE user_id = ?",
			"DELETE FROM webauthn_challenges WHERE user_id = ?",
			"DELETE FROM sign_in_links WHERE user_id = ?",
		} {
			if _, err := tx.ExecContext(ctx, q, userID); err != nil {
				return fmt.Errorf("resetting user: %w", err)
			}
		}
		var err error
		link, err = a.newSignInLink(ctx, tx, userID, cliLinkTTL)
		return err
	})
	if err != nil {
		return UserInfo{}, "", err
	}
	a.log.InfoContext(ctx, "user reset: sessions and passkeys revoked", "user_id", userID)
	u, err := a.userInfo(ctx, userID)
	return u, link, err
}

// findUser resolves a user id or an email that matches exactly one user.
func (a *Auth) findUser(ctx context.Context, who string) (string, error) {
	who = strings.TrimSpace(who)
	if who == "" {
		return "", errors.New("give --email (or --id)")
	}
	var id string
	err := a.db.QueryRowContext(ctx, "SELECT id FROM users WHERE id = ?", who).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !isNoRows(err) {
		return "", fmt.Errorf("finding user: %w", err)
	}
	email, ok := normEmail(who)
	if !ok {
		return "", fmt.Errorf("no user with id %q", who)
	}
	rows, err := a.db.QueryContext(ctx, "SELECT id FROM users WHERE lower(email) = ? ORDER BY created_at", email)
	if err != nil {
		return "", fmt.Errorf("finding user: %w", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		if err := rows.Scan(&id); err != nil {
			return "", err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	switch len(ids) {
	case 0:
		return "", fmt.Errorf("no user with email %s", email)
	case 1:
		return ids[0], nil
	default:
		return "", fmt.Errorf("%d users have email %s (%s): give --id", len(ids), email, strings.Join(ids, ", "))
	}
}

// ListUsers returns every user, oldest first.
func (a *Auth) ListUsers(ctx context.Context) ([]UserInfo, error) {
	rows, err := a.db.QueryContext(ctx, "SELECT id FROM users ORDER BY created_at, id")
	if err != nil {
		return nil, fmt.Errorf("listing users: %w", err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]UserInfo, 0, len(ids))
	for _, id := range ids {
		u, err := a.userInfo(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, nil
}

func (a *Auth) userInfo(ctx context.Context, userID string) (UserInfo, error) {
	u := UserInfo{ID: userID}
	var (
		email    sql.NullString
		disabled sql.NullTime
	)
	err := a.db.QueryRowContext(ctx, `SELECT u.display_name, u.email, u.email_verified, u.created_at, u.disabled_at,
		  COALESCE((SELECT i.issuer FROM identities i WHERE i.user_id = u.id ORDER BY i.created_at LIMIT 1), ''),
		  COALESCE((SELECT i.subject FROM identities i WHERE i.user_id = u.id ORDER BY i.created_at LIMIT 1), ''),
		  (SELECT COUNT(*) FROM passkeys k WHERE k.user_id = u.id),
		  (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id)
		FROM users u WHERE u.id = ?`, userID).
		Scan(&u.Name, &email, &u.EmailVerified, &u.CreatedAt, &disabled, &u.Issuer, &u.Subject, &u.Passkeys, &u.Sessions)
	if err != nil {
		return u, fmt.Errorf("reading user: %w", err)
	}
	u.Email, u.Disabled = email.String, disabled.Valid
	rows, err := a.db.QueryContext(ctx, `SELECT o.id, o.name, m.role FROM memberships m
		JOIN organizations o ON o.id = m.org_id WHERE m.user_id = ? ORDER BY m.created_at, o.id`, userID)
	if err != nil {
		return u, fmt.Errorf("reading memberships: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var o OrgRole
		if err := rows.Scan(&o.OrgID, &o.OrgName, &o.Role); err != nil {
			return u, err
		}
		u.Orgs = append(u.Orgs, o)
	}
	return u, rows.Err()
}
