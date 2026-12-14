package signing

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/store"
)

type session struct {
	id, gen, consent              string
	e                             envelopeState
	p                             recipient
	expiry                        time.Time
	accepted                      *time.Time
	access, email                 bool
	accessFailures, emailFailures int
	emailHash                     *string
	emailExpiry, emailSent        *time.Time
}

func (a session) verified() bool { return (a.p.code == nil || a.access) && (!a.e.emailCode || a.email) }

func (s *Service) authenticate(ctx context.Context, tx *store.Tx, id string) (session, error) {
	a := session{id: id}
	var eid, sid string
	err := tx.QueryRowContext(ctx, `SELECT p.envelope_id,p.id FROM signer_sessions ss
		JOIN signer_links l ON l.generation=ss.generation JOIN signers p ON p.id=l.signer_id WHERE ss.id=?`, id).Scan(&eid, &sid)
	if errors.Is(err, sql.ErrNoRows) {
		return a, invalid
	}
	if err != nil {
		return a, err
	}
	a.e, err = load(ctx, tx, eid)
	if err != nil {
		return a, err
	}
	now := s.now()
	if !a.e.active(now) {
		return a, invalid
	}
	a.p, err = checkTurn(ctx, tx, a.e, sid)
	if err != nil {
		return a, err
	}
	err = tx.QueryRowContext(ctx, `SELECT ss.generation,ss.consent_record,ss.consented_at,ss.access_verified,ss.email_verified,
		l.expires_at,l.access_failures,l.email_failures,ss.email_hash,ss.email_expires,l.email_sent_at
		FROM signer_sessions ss JOIN signer_links l ON l.generation=ss.generation
		WHERE ss.id=? AND l.signer_id=? AND ss.idle_until>? AND l.expires_at>?`, id, sid, now, now).
		Scan(&a.gen, &a.consent, &a.accepted, &a.access, &a.email, &a.expiry, &a.accessFailures, &a.emailFailures, &a.emailHash, &a.emailExpiry, &a.emailSent)
	if errors.Is(err, sql.ErrNoRows) {
		return a, invalid
	}
	if err != nil {
		return a, err
	}
	_, err = tx.ExecContext(ctx, "UPDATE signer_sessions SET idle_until=? WHERE id=?", now.Add(2*time.Hour), id)
	return a, err
}

func (s *Service) withSession(r *http.Request, needVerification bool, fn func(*store.Tx, *session) error) error {
	c, err := r.Cookie(cookieName)
	if err != nil || len(c.Value) != 43 {
		return invalid
	}
	ctx := r.Context()
	return s.db.InTx(ctx, func(tx *store.Tx) error {
		a, err := s.authenticate(ctx, tx, hash(c.Value))
		if err != nil {
			return err
		}
		if r.Pattern != "GET /api/sign/session" && (r.Header.Get("X-Envelope-ID") != "sr_"+a.e.id || r.Header.Get("X-Signer-ID") != "sig_"+a.p.id) {
			return &problem{409, "signer_mismatch", "This page belongs to a different signing session. Reopen its signing link."}
		}
		if needVerification && !a.verified() {
			return required
		}
		return fn(tx, &a)
	})
}

type view struct {
	EnvelopeID     string           `json:"envelope_id"`
	Title          string           `json:"envelope_title"`
	SenderName     string           `json:"sender_name"`
	SenderEmail    string           `json:"sender_email"`
	Org            string           `json:"organisation_name"`
	Color          string           `json:"organisation_brand_color"`
	Signer         envelope.Signer  `json:"signer"`
	Status         string           `json:"status"`
	Pages          int              `json:"page_count"`
	RequiresCode   bool             `json:"requires_access_code"`
	AccessVerified bool             `json:"access_code_verified"`
	RequiresEmail  bool             `json:"requires_email_code"`
	EmailVerified  bool             `json:"email_code_verified"`
	Consent        string           `json:"consent_text"`
	Accepted       *time.Time       `json:"consented_at"`
	Completed      *time.Time       `json:"completed_at"`
	Declined       *time.Time       `json:"declined_at"`
	Reason         *string          `json:"decline_reason"`
	Expires        *time.Time       `json:"expires_at"`
	Fields         []envelope.Field `json:"fields"`
	Readonly       []envelope.Field `json:"readonly_fields"`
	Download       *string          `json:"download_url"`
	Certificate    *string          `json:"certificate_url"`
}

func (a session) view(ctx context.Context, tx *store.Tx) (view, error) {
	v := view{
		EnvelopeID:  "sr_" + a.e.id,
		Title:       a.e.title,
		SenderName:  a.e.sender.Name,
		SenderEmail: a.e.sender.Email,
		Org:         a.e.orgName,
		Color:       "#18181b",
		Signer: envelope.Signer{
			ID:     "sig_" + a.p.id,
			Name:   a.p.to.Name,
			Email:  a.p.to.Email,
			Order:  a.p.order,
			Status: "waiting",
			Role:   a.p.role,
		},
		Status:         "active",
		RequiresCode:   a.p.code != nil,
		AccessVerified: a.p.code == nil || a.access,
		RequiresEmail:  a.e.emailCode,
		EmailVerified:  !a.e.emailCode || a.email,
		Consent:        a.consent,
		Accepted:       a.accepted,
		Expires:        &a.expiry,
		Fields:         []envelope.Field{},
		Readonly:       []envelope.Field{},
	}
	if !a.verified() {
		return v, nil
	}
	v.Pages = a.e.pages
	rows, err := tx.QueryContext(ctx, `SELECT f.id,f.signer_id,f.role,f.type,f.page,f.x,f.y,f.width,f.height,f.required,f.label,f.validation_pattern,CASE WHEN f.signer_id=? THEN f.default_value ELSE '' END,f.value,f.signature_data_url,f.filled_at
	FROM fields f JOIN signers p ON p.id=f.signer_id WHERE f.envelope_id=? AND
	(f.signer_id=? OR (p.status='signed' AND (f.value IS NOT NULL OR f.signature_data_url IS NOT NULL))) ORDER BY f.page,f.y,f.x,f.id`, a.p.id, a.e.id, a.p.id)
	if err != nil {
		return v, err
	}
	defer rows.Close()
	for rows.Next() {
		var f envelope.Field
		if err = rows.Scan(&f.ID, &f.SignerID, &f.Role, &f.Type, &f.Page, &f.X, &f.Y, &f.Width, &f.Height, &f.Required, &f.Label, &f.Pattern, &f.DefaultValue, &f.Value, &f.SignatureDataURL, &f.FilledAt); err != nil {
			return v, err
		}
		own := f.SignerID == a.p.id
		f.SignerID = "sig_" + f.SignerID
		if own {
			v.Fields = append(v.Fields, f)
		} else {
			v.Readonly = append(v.Readonly, f)
		}
	}
	return v, rows.Err()
}

func (s *Service) viewed(ctx context.Context, tx *store.Tx, a *session, req evidence) error {
	if !a.verified() || a.p.status != "waiting" {
		return nil
	}
	if _, err := tx.ExecContext(ctx, "UPDATE signers SET status='viewed' WHERE id=?", a.p.id); err != nil {
		return err
	}
	a.p.status = "viewed"
	return s.record(ctx, tx, a.e.id, a.p.id, audit.ActionSignerViewed, req, nil)
}
