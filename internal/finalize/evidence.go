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
	"github.com/VisiOffice/sign/internal/pdfsign"
	"github.com/VisiOffice/sign/internal/store"
)

func stampFields(ctx context.Context, tx *store.Tx, id string) ([]pdfsign.Field, error) {
	rows, err := tx.QueryContext(ctx, `SELECT f.type,f.page,f.x,f.y,f.width,f.height,f.required,
		COALESCE(f.signature_data_url,f.value,'') FROM fields f JOIN signers s ON s.id=f.signer_id
		WHERE f.envelope_id=? AND s.status='signed' ORDER BY f.page,f.y,f.x,f.id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var fields []pdfsign.Field
	for rows.Next() {
		var f pdfsign.Field
		var required bool
		if err := rows.Scan(&f.Kind, &f.Page, &f.X, &f.Y, &f.W, &f.H, &required, &f.Value); err != nil {
			return nil, err
		}
		if strings.TrimSpace(f.Value) == "" || f.Kind == pdfsign.Checkbox && f.Value == "false" {
			if required {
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
	return fields, rows.Err()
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

	rows, err := tx.QueryContext(ctx, `SELECT id,name,email,CASE WHEN lower(role)='cc' THEN 'CC recipient' ELSE status END,signed_at,consent_text FROM signers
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
		var signedAt sql.NullTime
		if err := rows.Scan(&signerID, &signer.Name, &signer.Email, &signer.Status, &signedAt, &consent); err != nil {
			return d, "", err
		}
		if signer.Status == "signed" {
			if !signedAt.Valid || consent == "" {
				return d, "", errors.New("missing signer completion evidence")
			}
			signer.SignedAt = signedAt.Time
			signer.ConsentAt = signedAt.Time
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
					signer.ConsentAt = signer.SignedAt
				}
			case audit.ActionSignerVerified:
				method, _ := e.Metadata["method"].(string)
				success, _ := e.Metadata["success"].(bool)
				if success && method != "" {
					signer.VerificationMethod = method
				}
			case audit.ActionSignerConsent:
				signer.ConsentAt = e.OccurredAt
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
