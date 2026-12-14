package finalize

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/VisiOffice/sign/internal/certificate"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/webhook"
)

// notify emails the finished files to the sender and every signer. The sender gets them
// attached as far as the attachment cap allows, with links to the app's downloads, which need
// their session. A signer has no account: they get the files attached, and only when the
// files are over the cap, a signer-scoped download link (see downloads.go) for what is missing.
func (s *Service) notify(ctx context.Context, tx *store.Tx, org string, d certificate.Data, signed, cert mail.BlobAttachment) error {
	id := "sr_" + d.EnvelopeID
	base := strings.TrimRight(s.baseURL, "/")
	files := []mail.BlobAttachment{signed, cert}
	// When only the document fits, attach it and link both files.
	fits := signed.Size+cert.Size <= mail.DefaultMaxAttachmentBytes
	signedOnly := !fits && signed.Size <= mail.DefaultMaxAttachmentBytes
	seen := map[string]bool{}
	send := func(addr mail.Address, links string, marker string) error {
		addr.Name = mailHeader(addr.Name)
		data := mail.AllCompletedData{To: addr, DocumentTitle: mailHeader(d.DocumentTitle), CompletedAt: d.CompletedAt, BlobAttachments: files}
		if links != "" {
			data.DocumentURL, data.CertificateURL = links+"signed.pdf", links+"certificate.pdf"
		}
		if signedOnly {
			data.BlobAttachments = nil
		}
		msg, err := mail.AllCompleted(data)
		if err != nil {
			return err
		}
		if signedOnly {
			msg.BlobAttachments = files[:1]
		}
		if marker != "" {
			msg.Text = marker + "\n" + msg.Text
		}
		_, err = mail.Enqueue(ctx, tx, msg)
		return err
	}
	if d.Sender.Email != "" {
		seen[d.Sender.Email] = true
		if err := send(mail.Address{Name: d.Sender.Name, Email: d.Sender.Email}, base+"/api/envelopes/"+id+"/", ""); err != nil {
			return err
		}
	}
	for _, p := range d.Signers {
		if seen[p.Email] {
			continue
		}
		seen[p.Email] = true
		links, marker := "", ""
		if !fits {
			grant, err := s.grantDownload(ctx, tx, d.EnvelopeID, p.Email, d.CompletedAt)
			if err != nil {
				return err
			}
			links, marker = base+pendingDownload(grant), downloadPrefix+grant
		}
		if err := send(mail.Address{Name: p.Name, Email: p.Email}, links, marker); err != nil {
			return err
		}
	}
	evID, err := webhook.NewEventID()
	if err != nil {
		return err
	}
	request, err := json.Marshal(map[string]any{
		"id": id, "title": d.DocumentTitle, "status": "completed", "completed_at": d.CompletedAt,
		"document_sha256": d.OriginalSHA256, "signed_document_sha256": signed.SHA256, "certificate_sha256": cert.SHA256,
	})
	if err != nil {
		return err
	}
	payload, err := webhook.Payload(webhook.Event{ID: evID, Type: webhook.EventCompleted, CreatedAt: d.CompletedAt, SignatureRequest: request})
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO webhook_events (id,org_id,envelope_id,event_type,payload,created_at) VALUES (?,?,?,?,?,?)", evID, org, d.EnvelopeID, webhook.EventCompleted, string(payload), d.CompletedAt)
	return err
}

// Envelope titles and display names are free text. Fold them before using them in mail headers.
func mailHeader(value string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(value, "\x00", " ")), " ")
}
