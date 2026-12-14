package envelope

import (
	"context"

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
	return e, e.load(ctx, tx, a)
}
