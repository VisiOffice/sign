package envelope

import (
	"context"
	"strings"

	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
)

// CopyRecipient receives the finished files. The reserved CC role is already excluded
// from signing turns, verification, and the count of outstanding signatures.
type CopyRecipient struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

// Validate the same mailbox that the outbox will use for invitations and copies.
func validateRecipient(name, email string) error {
	if name == "" || (mail.Address{Name: name, Email: email}).Validate("recipient") != nil {
		return ValidationError("each recipient needs a name and a valid email")
	}
	return nil
}

func addCopy(ctx context.Context, tx *store.Tx, eid string, p CopyRecipient) (CopyRecipient, error) {
	p.Name, p.Email = strings.TrimSpace(p.Name), strings.TrimSpace(p.Email)
	if err := validateRecipient(p.Name, p.Email); err != nil {
		return p, err
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM signers WHERE envelope_id=? AND lower(role)='cc' AND lower(email)=lower(?))", eid, p.Email).Scan(&exists); err != nil {
		return p, err
	}
	if exists {
		return p, ValidationError("duplicate CC email")
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO signers(id,envelope_id,name,email,role,order_index)
		SELECT ?,?,?,?,'cc',coalesce(max(order_index),0)+1 FROM signers WHERE envelope_id=?`, store.NewID(), eid, p.Name, p.Email, eid)
	return p, err
}

// A send notice is opt-in and contains no credential or document attachment.
func notifyCopies(ctx context.Context, tx *store.Tx, e Envelope) error {
	ps, err := readSigners(ctx, tx, e.ID)
	if err != nil {
		return err
	}
	title := strings.Join(strings.Fields(strings.ReplaceAll(e.Title, "\x00", "")), " ")
	for _, p := range ps {
		if !isCC(p) {
			continue
		}
		_, err := mail.Enqueue(ctx, tx, mail.Message{Kind: "cc_notice", To: mail.Address{Name: p.Name, Email: p.Email}, Subject: "Sent for signature: " + title,
			Text: title + " has been sent for signature. You will receive a copy when signing is complete."})
		if err != nil {
			return err
		}
	}
	return nil
}
