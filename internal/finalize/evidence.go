package finalize

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/certificate"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/pdfsign"
	"github.com/VisiOffice/sign/internal/store"
)

func stampFields(ctx context.Context, tx *store.Tx, id string) ([]pdfsign.Field, error) {
	stored, err := envelope.EvidenceFields(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	trail, err := audit.InTx(tx).List(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := audit.Verify(trail); err != nil {
		return nil, jobs.Permanent(err)
	}
	digests := make(map[string]string)
	for _, event := range trail {
		if event.Action == audit.ActionSignerSigned {
			signer, _ := event.Metadata["signer_id"].(string)
			digests[signer], _ = event.Metadata["fields_sha256"].(string)
		}
	}
	grouped := make(map[string][]envelope.Field)
	for _, field := range stored {
		grouped[field.SignerID] = append(grouped[field.SignerID], field)
	}
	rows, err := tx.QueryContext(ctx, "SELECT id FROM signers WHERE envelope_id=? AND status='signed'", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	signed := make(map[string]bool)
	for rows.Next() {
		var sid string
		if err := rows.Scan(&sid); err != nil {
			return nil, err
		}
		matches, err := envelope.MatchFieldDigest(grouped[sid], digests[sid])
		if err != nil {
			return nil, err
		}
		if !matches {
			return nil, jobs.Permanent(errors.New("signed field digest differs from audit evidence"))
		}
		signed[sid] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(signed) != len(digests) {
		return nil, jobs.Permanent(errors.New("signed field digest has no matching signer"))
	}

	var fields []pdfsign.Field
	for _, row := range stored {
		if !signed[row.SignerID] {
			continue
		}
		f := pdfsign.Field{Kind: pdfsign.FieldKind(row.Type), Page: row.Page, X: row.X, Y: row.Y, W: row.Width, H: row.Height}
		if row.SignatureDataURL != nil {
			f.Value = *row.SignatureDataURL
		} else if row.Value != nil {
			f.Value = *row.Value
		}
		if strings.TrimSpace(f.Value) == "" || f.Kind == pdfsign.Checkbox && f.Value == "false" {
			if row.Required {
				return nil, errors.New("missing required signed field")
			}
			continue
		}
		if f.Kind == pdfsign.Date {
			date, err := time.Parse(time.DateOnly, f.Value)
			if err != nil {
				return nil, errors.New("invalid signed date field")
			}
			f.Value = date.Format("2 January 2006")
		}
		fields = append(fields, f)
	}
	return fields, nil
}

func certificateData(ctx context.Context, tx *store.Tx, id, signedSHA string, prepared time.Time) (certificate.Data, string, error) {
	d := certificate.Data{EnvelopeID: id, SignedSHA256: signedSHA, CompletedAt: prepared}
	var org string
	var report []byte
	// A programmatic sender's contact is the user who issued the key in this organization.
	err := tx.QueryRowContext(ctx, `SELECT e.org_id,e.title,e.sent_at,v.sha256,v.repair_report,
		COALESCE(u.display_name,''),COALESCE(u.email,'') FROM envelopes e
		JOIN document_versions v ON v.id=e.document_version_id
		JOIN envelope_senders es ON es.envelope_id=e.id
		LEFT JOIN users u ON u.id=es.user_id WHERE e.id=?`, id).
		Scan(&org, &d.DocumentTitle, &d.SentAt, &d.OriginalSHA256, &report, &d.Sender.Name, &d.Sender.Email)
	if err != nil {
		return d, "", err
	}
	repair, err := envelope.UploadRepairNote(report, d.OriginalSHA256)
	if err != nil {
		return d, "", err
	}
	trail, err := audit.InTx(tx).List(ctx, id)
	if err != nil {
		return d, "", err
	}
	head, err := audit.Head(trail)
	if err != nil {
		return d, "", err
	}
	if head.EnvelopeID != id {
		return d, "", errors.New("audit trail belongs to another envelope")
	}
	d.AuditChainHead = head.Hash.String()
	if last := trail[len(trail)-1].OccurredAt; last.After(d.CompletedAt) {
		d.CompletedAt = last
	}

	rows, err := tx.QueryContext(ctx, `SELECT id,name,email,CASE WHEN lower(role)='cc' THEN 'CC recipient' ELSE status END,signed_at,consent_text,consented_at FROM signers
		WHERE envelope_id=? ORDER BY order_index,id`, id)
	if err != nil {
		return d, "", err
	}
	defer rows.Close()
	index := map[string]int{}
	consents := map[string]string{}
	for rows.Next() {
		var signer certificate.Signer
		var signerID, consent string
		var signedAt, consentAt sql.NullTime
		if err := rows.Scan(&signerID, &signer.Name, &signer.Email, &signer.Status, &signedAt, &consent, &consentAt); err != nil {
			return d, "", err
		}
		if signer.Status == "signed" {
			if !signedAt.Valid || consent == "" {
				return d, "", errors.New("missing signer completion evidence")
			}
			signer.SignedAt = signedAt.Time
			signer.ConsentAt = signedAt.Time // Self-signing accepts consent with the signature.
			if consentAt.Valid {
				signer.ConsentAt = consentAt.Time
			}
			signer.ConsentTextHash = digest([]byte(consent))
			consents[signerID] = consent
		}
		index[signerID] = len(d.Signers)
		d.Signers = append(d.Signers, signer)
	}
	if err := rows.Err(); err != nil {
		return d, "", err
	}

	for _, e := range trail {
		if e.Action == audit.ActionEnvelopeSent || e.Action == audit.ActionSignerSigned {
			if sha, ok := e.Metadata["document_sha256"].(string); ok && sha != d.OriginalSHA256 {
				return d, "", errors.New("pinned document differs from the audit trail")
			}
		}
		// Preserve all event evidence, including metadata, IDs and link hashes, in sequence.
		raw, err := json.Marshal(e)
		if err != nil {
			return d, "", err
		}
		view := certificate.AuditEvent{Time: e.OccurredAt, Action: string(e.Action), Actor: string(e.Actor.Kind) + " " + e.Actor.ID, IP: e.IP, Details: string(raw)}
		if e.Action == audit.ActionEnvelopeCreated {
			if hash, ok := e.Metadata["repair_report_sha256"]; ok && hash != digest(report) {
				return d, "", errors.New("PDF repair differs from the audit trail")
			}
			if repair != "" {
				view.Details = repair + "\n" + view.Details
			}
		}
		signerID, _ := e.Metadata["signer_id"].(string)
		if signerID == "" && e.Actor.Kind == audit.ActorSigner {
			signerID = e.Actor.ID
		}
		if i, ok := index[signerID]; ok {
			signer := &d.Signers[i]
			switch e.Action {
			case audit.ActionEnvelopeCorrected:
				if e.Metadata["new_email"] != nil {
					// Prior events remain in the trail, but belong to the former recipient.
					signer.VerificationMethod, signer.IP, signer.UserAgent = "", "", ""
				}
			case audit.ActionSignerVerified:
				method, _ := e.Metadata["method"].(string)
				success, _ := e.Metadata["success"].(bool)
				if success && method != "" {
					signer.VerificationMethod = method
				}
			case audit.ActionSignerSigned:
				if hash, ok := e.Metadata["consent_sha256"].(string); ok && hash != signer.ConsentTextHash {
					return d, "", errors.New("signer consent differs from the audit trail")
				}
				view.Details += "\nConsent: " + consents[signerID]
			}
			if e.Action == audit.ActionSignerSigned || e.Action == audit.ActionSignerConsent || e.Action == audit.ActionSignerVerified || e.Action == audit.ActionSignerViewed {
				if e.IP != "" {
					signer.IP = e.IP
				}
				if e.UserAgent != "" {
					signer.UserAgent = e.UserAgent
				}
			}
		}
		if e.Action == audit.ActionEnvelopeSent && e.Actor.Kind == audit.ActorSender {
			if name, ok := e.Metadata["actor_name"].(string); ok {
				d.Sender.Name = name
			}
			if email, ok := e.Metadata["actor_email"].(string); ok {
				d.Sender.Email = email
			}
		}
		d.Events = append(d.Events, view)
	}
	return d, org, nil
}
