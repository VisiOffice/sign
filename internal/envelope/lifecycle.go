package envelope

import (
	"context"
	"errors"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/store"
)

// The draft lifecycle for Go callers. The HTTP handlers use these same methods. Envelope ids
// passed in are internal (without "sr_"); returned envelopes carry their public ids. Errors are
// ValidationError, StateError, or a not-found error (sql.ErrNoRows or store.ErrNotFound) when the
// document, version, envelope or a referenced signer does not exist in a's organisation.

// WithClientIP returns ctx carrying the caller's IP address, which audit events record.
func WithClientIP(ctx context.Context, ip string) context.Context {
	return context.WithValue(ctx, requestIPKey{}, ip)
}

// ClientIP returns the IP address WithClientIP put in ctx, or "".
func ClientIP(ctx context.Context) string {
	ip, _ := ctx.Value(requestIPKey{}).(string)
	return ip
}

// Create makes a draft of documentID pinned to versionID (its latest version when empty) and
// applies p exactly as Update would; without p.Fields the document's suggested fields are placed,
// and without p.Title the draft takes the document's title. When send is non-nil the draft is
// then sent as Send would. All of it is one transaction: on any error nothing is stored, no audit
// event is written and no job is queued.
func (s *Service) Create(ctx context.Context, a actor.Actor, documentID, versionID string, p Patch, send *SendOptions) (Envelope, error) {
	var out Envelope
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		id, err := createDraft(ctx, tx, a, documentID, versionID)
		if err != nil {
			return err
		}
		e, err := readEnvelope(ctx, tx, id, a.OrgID, true)
		if err != nil {
			return err
		}
		if err = patch(ctx, tx, a, e, p); err != nil {
			return err
		}
		if send != nil {
			if e, err = readEnvelope(ctx, tx, id, a.OrgID, false); err != nil {
				return err
			}
			if err = sendDraft(ctx, tx, a, e, *send); err != nil {
				return err
			}
		}
		out, err = view(ctx, tx, a, id)
		return err
	})
	return out, err
}

// Update edits a draft's title, message, signing order, recipients, fields, reminders and expiry.
func (s *Service) Update(ctx context.Context, a actor.Actor, id string, p Patch) (Envelope, error) {
	return s.mutate(ctx, a, id, func(tx *store.Tx, e Envelope) error { return patch(ctx, tx, a, e, p) })
}

// Send checks that a draft is ready, sends it, records the audit event and queues the signer
// notifications, in one transaction.
func (s *Service) Send(ctx context.Context, a actor.Actor, id string, o SendOptions) (Envelope, error) {
	return s.mutate(ctx, a, id, func(tx *store.Tx, e Envelope) error { return sendDraft(ctx, tx, a, e, o) })
}

// Get returns one of a's organisation's envelopes with its signers, fields and audit trail.
func (s *Service) Get(ctx context.Context, a actor.Actor, id string) (Envelope, error) {
	return s.mutate(ctx, a, id, nil)
}

// Void cancels a draft or a sent envelope with a reason, records the audit event and queues the
// notices to recipients who were already asked to sign, in one transaction.
func (s *Service) Void(ctx context.Context, a actor.Actor, id, reason string) (Envelope, error) {
	return s.mutate(ctx, a, id, func(tx *store.Tx, e Envelope) error { return voidEnvelope(ctx, tx, a, e, reason) })
}

// SelfSign signs the caller's own signer (the one bound with IsMe) with values and the consent
// text they accepted. It is open only to the user the envelope is sent on behalf of, in their
// own session, never to an API key; to anyone else the envelope does not exist. On a draft it
// seals that signer's fields before sending; on a sent envelope it takes the signer's turn.
func (s *Service) SelfSign(ctx context.Context, a actor.Actor, id string, values []Submission, consent string) (Envelope, error) {
	return s.mutate(ctx, a, id, func(tx *store.Tx, e Envelope) error { return selfSign(ctx, tx, a, e, values, consent) })
}

// DeleteDraft deletes a draft. Sent envelopes cannot be deleted.
func (s *Service) DeleteDraft(ctx context.Context, a actor.Actor, id string) error {
	return s.db.InTx(ctx, func(tx *store.Tx) error {
		e, err := readEnvelope(ctx, tx, id, a.OrgID, true)
		if err != nil {
			return err
		}
		if e.Status != "draft" {
			return StateError("only a draft can be deleted")
		}
		_, err = tx.ExecContext(ctx, "UPDATE envelopes SET deleted_at=? WHERE id=?", store.Now(), id)
		return err
	})
}

// mutate locks an envelope of a's organisation, applies fn (nil only reads), and returns the
// result, in one transaction.
func (s *Service) mutate(ctx context.Context, a actor.Actor, id string, fn func(*store.Tx, Envelope) error) (Envelope, error) {
	var out Envelope
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		e, err := readEnvelope(ctx, tx, id, a.OrgID, true)
		if err != nil {
			return err
		}
		if fn != nil {
			if err = fn(tx, e); err != nil {
				return err
			}
		}
		out, err = view(ctx, tx, a, id)
		return err
	})
	return out, err
}

// view reads an envelope with its signers, fields and audit trail as the API presents it.
func view(ctx context.Context, tx *store.Tx, a actor.Actor, id string) (Envelope, error) {
	e, err := readEnvelope(ctx, tx, id, a.OrgID, false)
	if err != nil {
		return Envelope{}, err
	}
	me, err := presentedUser(ctx, tx, a)
	if err != nil {
		return Envelope{}, err
	}
	return e, e.load(ctx, tx, me)
}

// presentedUser is the user whose signer is shown with is_me: the one a acts for, if any.
func presentedUser(ctx context.Context, q store.Querier, a actor.Actor) (string, error) {
	me, err := actingUser(ctx, q, a)
	if errors.Is(err, ErrNoSender) {
		return "", nil
	}
	return me, err
}
