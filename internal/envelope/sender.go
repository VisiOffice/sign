package envelope

import (
	"context"
	"database/sql"
	"errors"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/store"
)

// The self-sign rule. An envelope is sent on behalf of one user (view envelope_senders): the
// signed-in user who created it, or the user who created the API key that created it. Only
// that user's own signer can be bound to them (SignerInput.IsMe), and only that user, in their
// own browser session, can sign it there (SelfSign). An API key can therefore prepare a
// self-sign draft for the person who created the key, while that person is still an active
// member of the organisation with a verified email, but it can never sign for them.

// ErrNoSender means the caller has no user who could sign their own drafts: an API key whose
// creator has left the organisation, been disabled, or has no verified email.
var ErrNoSender = errors.New("envelope: no active sender for this caller")

// Sender is the person a caller's drafts are sent on behalf of.
type Sender struct {
	UserID string `json:"user_id"`
	Name   string `json:"name"`
	Email  string `json:"email"`
}

// Sender returns the person drafts that a creates are sent on behalf of, and who a signer with
// IsMe set is bound to: the signed-in user, or for an API key the user who created the key.
// It is ErrNoSender unless that user is an active member of a's organisation with a verified
// email address.
func (s *Service) Sender(ctx context.Context, a actor.Actor) (Sender, error) {
	var out Sender
	id, err := actingUser(ctx, s.db, a)
	if err != nil {
		return out, err
	}
	err = s.db.QueryRowContext(ctx, `SELECT u.id,coalesce(u.display_name,''),coalesce(u.email,'') FROM users u
		JOIN memberships m ON m.user_id=u.id AND m.org_id=?
		WHERE u.id=? AND u.disabled_at IS NULL AND u.email_verified AND coalesce(u.email,'')<>''`, a.OrgID, id).
		Scan(&out.UserID, &out.Name, &out.Email)
	if errors.Is(err, sql.ErrNoRows) {
		return Sender{}, ErrNoSender
	}
	if out.Name == "" {
		out.Name = out.Email
	}
	return out, err
}

// actingUser is the user a acts for when binding or signing its own signer: a session's user,
// or an API key's creator while they are an active member of the key's organisation. It is
// ErrNoSender when there is none.
func actingUser(ctx context.Context, q store.Querier, a actor.Actor) (string, error) {
	switch {
	case a.Via == actor.ViaSession && a.UserID != "":
		return a.UserID, nil
	case a.Via == actor.ViaAPIKey && a.KeyID != "":
		var id string
		err := q.QueryRowContext(ctx, `SELECT k.created_by FROM api_keys k
			JOIN memberships m ON m.user_id=k.created_by AND m.org_id=k.org_id
			JOIN users u ON u.id=k.created_by
			WHERE k.id=? AND k.org_id=? AND k.revoked_at IS NULL AND u.disabled_at IS NULL`, a.KeyID, a.OrgID).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNoSender
		}
		return id, err
	}
	return "", ErrNoSender
}

// senderUser is the user envelope id is sent on behalf of.
func senderUser(ctx context.Context, q store.Querier, id string) (string, error) {
	var user string
	err := q.QueryRowContext(ctx, "SELECT user_id FROM envelope_senders WHERE envelope_id=?", id).Scan(&user)
	return user, err
}

// ownsDraft reports whether a acts for the user envelope id is sent on behalf of.
func ownsDraft(ctx context.Context, q store.Querier, a actor.Actor, id string) (string, bool, error) {
	me, err := actingUser(ctx, q, a)
	if errors.Is(err, ErrNoSender) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	owner, err := senderUser(ctx, q, id)
	if err != nil {
		return "", false, err
	}
	return me, me == owner, nil
}
