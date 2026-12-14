package envelope

import (
	"context"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/store"
)

// SignerCorrection identifies an unsigned signer by public ID. Omitted fields are preserved.
type SignerCorrection struct {
	ID    string  `json:"id"`
	Name  *string `json:"name,omitempty"`
	Email *string `json:"email,omitempty"`
}

// Correction contains the permitted edits to a sent envelope.
type Correction struct {
	Signer    *SignerCorrection `json:"signer,omitempty"`
	Message   *string           `json:"message,omitempty"`
	ExpiresAt *time.Time        `json:"expires_at,omitempty"`
	AddCC     []CopyRecipient   `json:"add_cc,omitempty"`
}

// correctionAccess is shared by the action and the sender's document view.
func (e Envelope) correctionAccess(ctx context.Context, tx *store.Tx, me string) error {
	if me == "" {
		return store.ErrNotFound
	}
	owner, err := senderUser(ctx, tx, e.ID)
	if err != nil {
		return err
	}
	if owner != me {
		return store.ErrNotFound
	}
	if err := active(e); err != nil {
		return err
	}
	return checkAwaitingFinalize(ctx, tx, e.ID)
}

// Correct applies a sender's edits, revokes superseded credentials and records the
// changes under the same envelope lock used by signing and finalization.
func (s *Service) Correct(ctx context.Context, a actor.Actor, id string, c Correction) (Envelope, error) {
	if a.OrgID == "" {
		return Envelope{}, store.ErrNotFound
	}
	return s.mutate(ctx, a, id, func(tx *store.Tx, e Envelope) error {
		me, err := presentedUser(ctx, tx, a)
		if err != nil {
			return err
		}
		if err := e.correctionAccess(ctx, tx, me); err != nil {
			return err
		}
		meta := map[string]any{}
		var changes []string
		if c.Signer != nil {
			changed, err := correctSigner(ctx, tx, id, *c.Signer, meta)
			if err != nil {
				return err
			}
			changes = append(changes, changed...)
		}
		if c.ExpiresAt != nil {
			exp := c.ExpiresAt.UTC().Truncate(time.Microsecond)
			if !exp.After(store.Now()) || e.ExpiresAt != nil && exp.Before(*e.ExpiresAt) {
				return ValidationError("expiry must be in the future and cannot be shortened")
			}
			if e.ExpiresAt == nil || !exp.Equal(*e.ExpiresAt) {
				if e.ExpiresAt != nil {
					meta["old_expires_at"] = e.ExpiresAt.UTC().Format(time.RFC3339Nano)
				}
				meta["new_expires_at"] = exp.Format(time.RFC3339Nano)
				e.ExpiresAt = &exp
				changes = append(changes, "expiry")
			}
		}
		if c.Message != nil && *c.Message != e.Message {
			// The message is free text and can contain sensitive delivery instructions.
			meta["old_message_sha256"], meta["new_message_sha256"] = digest([]byte(e.Message)), digest([]byte(*c.Message))
			e.Message = *c.Message
			changes = append(changes, "message")
		}
		if len(c.AddCC) > 0 {
			var added []any
			for _, recipient := range c.AddCC {
				p, err := addCopy(ctx, tx, id, recipient)
				if err != nil {
					return err
				}
				added = append(added, map[string]any{"name": p.Name, "email": p.Email})
			}
			meta["added_cc"] = added
			changes = append(changes, "CC recipients")
		}
		if len(changes) == 0 {
			return ValidationError("provide a change to apply")
		}
		if _, err := tx.ExecContext(ctx, "UPDATE envelopes SET expires_at=?,message=?,updated_at=? WHERE id=?", e.ExpiresAt, e.Message, store.Now(), id); err != nil {
			return err
		}
		meta["summary"] = "Corrected " + strings.Join(changes, ", ")
		return record(ctx, tx, id, audit.ActionEnvelopeCorrected, caller(a), meta)
	})
}

func correctSigner(ctx context.Context, tx *store.Tx, eid string, c SignerCorrection, meta map[string]any) ([]string, error) {
	sid, ok := strings.CutPrefix(c.ID, "sig_")
	if !ok || sid == "" {
		return nil, ValidationError("provide a signer id")
	}
	var p Signer
	err := tx.QueryRowContext(ctx, "SELECT name,email,status,role FROM signers WHERE envelope_id=? AND id=?", eid, sid).Scan(&p.Name, &p.Email, &p.Status, &p.Role)
	if err != nil {
		return nil, err
	}
	if isCC(p) || p.Status == "signed" || p.Status == "declined" {
		return nil, StateError("only an unsigned, active or pending signer can be corrected")
	}
	var changes []string
	if c.Name != nil && strings.TrimSpace(*c.Name) != p.Name {
		name := strings.TrimSpace(*c.Name)
		meta["old_name"], meta["new_name"] = p.Name, name
		p.Name = name
		changes = append(changes, "signer name")
	}
	if c.Email != nil && strings.TrimSpace(*c.Email) != p.Email {
		email := strings.TrimSpace(*c.Email)
		meta["old_email"], meta["new_email"] = p.Email, email
		p.Email = email
		// Deleting the generation cascades to every session and verification code.
		if _, err := tx.ExecContext(ctx, "DELETE FROM signer_links WHERE signer_id=?", sid); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE signers SET user_id=NULL,url_delivery=FALSE,link_issued_at=NULL,notified_at=NULL,reminder_count=0,
			consented_at=NULL,consent_version=NULL,consent_text='',
			status=CASE WHEN status='viewed' THEN 'waiting' ELSE status END WHERE id=?`, sid); err != nil {
			return nil, err
		}
		// The new recipient must supply their own values. Placements and defaults stay pinned.
		if _, err := tx.ExecContext(ctx, "UPDATE fields SET value=NULL,signature_data_url=NULL,filled_at=NULL WHERE envelope_id=? AND signer_id=?", eid, sid); err != nil {
			return nil, err
		}
		if err := enqueue(ctx, tx, eid, "envelope.notify_signers"); err != nil {
			return nil, err
		}
		changes = append(changes, "signer email")
	}
	if len(changes) > 0 {
		if err := validateRecipient(p.Name, p.Email); err != nil {
			return nil, err
		}
		meta["signer_id"] = sid
		_, err = tx.ExecContext(ctx, "UPDATE signers SET name=?,email=? WHERE id=?", p.Name, p.Email, sid)
	}
	return changes, err
}
