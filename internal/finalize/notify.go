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

func (s *Service) notify(ctx context.Context, tx *store.Tx, org string, d certificate.Data, signed, cert mail.BlobAttachment) error {
	id := "sr_" + d.EnvelopeID
	url := strings.TrimRight(s.baseURL, "/") + "/api/envelopes/" + id + "/"
	var to []mail.Address
	if d.Sender.Email != "" {
		to = append(to, mail.Address{Name: d.Sender.Name, Email: d.Sender.Email})
	}
	for _, p := range d.Signers {
		to = append(to, mail.Address{Name: p.Name, Email: p.Email})
	}
	files := []mail.BlobAttachment{signed, cert}
	// When only the document fits, use the template with download links and attach that file.
	signedOnly := signed.Size <= mail.DefaultMaxAttachmentBytes && signed.Size+cert.Size > mail.DefaultMaxAttachmentBytes
	seen := map[string]bool{}
	for _, addr := range to {
		if seen[addr.Email] {
			continue
		}
		seen[addr.Email] = true
		addr.Name = mailHeader(addr.Name)
		data := mail.AllCompletedData{
			To: addr, DocumentTitle: mailHeader(d.DocumentTitle), CompletedAt: d.CompletedAt,
			DocumentURL: url + "signed.pdf", CertificateURL: url + "certificate.pdf", BlobAttachments: files,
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
		if _, err := mail.Enqueue(ctx, tx, msg); err != nil {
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
