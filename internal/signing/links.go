package signing

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
)

type issueKind string

const (
	invitation issueKind = "invitation"
	reminder   issueKind = "reminder"
	copyLink   issueKind = "copy"
)

// Replacing the generation revokes even sessions already exchanged from the old link.
// The mail outbox holds a delivery reference. Only its transport mints the bearer.
func (s *Service) issue(ctx context.Context, tx *store.Tx, e envelopeState, p recipient, kind issueKind, who audit.Actor, req evidence) (string, time.Time, error) {
	now := s.now()
	exp := now.Add(14 * 24 * time.Hour)
	if e.expires != nil && e.expires.Before(exp) {
		exp = *e.expires
	}
	gen := store.NewID()
	if _, err := tx.ExecContext(ctx, "DELETE FROM signer_links WHERE signer_id=?", p.id); err != nil {
		return "", exp, err
	}
	var digest any
	var link string
	if kind == copyLink {
		raw := token()
		digest = hash(raw)
		link = s.origin + "/sign/" + raw
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO signer_links(signer_id,generation,token_hash,expires_at) VALUES(?,?,?,?)", p.id, gen, digest, exp); err != nil {
		return "", exp, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE signers SET link_issued_at=? WHERE id=?", now, p.id); err != nil {
		return "", exp, err
	}
	if kind != copyLink {
		placeholder := s.origin + "/sign/pending-" + gen
		var msg mail.Message
		var err error
		if kind == reminder {
			msg, err = mail.Reminder(mail.ReminderData{To: p.to, DocumentTitle: e.title, SenderName: e.sender.Name, Message: e.message, SigningURL: placeholder, ExpiresAt: exp})
		} else {
			msg, err = mail.SigningRequest(mail.SigningRequestData{To: p.to, DocumentTitle: e.title, SenderName: e.sender.Name, SenderEmail: e.sender.Email, Message: e.message, SigningURL: placeholder, ExpiresAt: exp})
		}
		if err != nil {
			return "", exp, err
		}
		msg.Text = deliveryPrefix + gen + "\n" + msg.Text
		if _, err = mail.Enqueue(ctx, tx, msg); err != nil {
			return "", exp, err
		}
		count := 0
		if kind == reminder {
			count = 1
		}
		if _, err = tx.ExecContext(ctx, "UPDATE signers SET notified_at=?,reminder_count=reminder_count+? WHERE id=?", now, count, p.id); err != nil {
			return "", exp, err
		}
	}
	_, err := audit.Append(ctx, audit.InTx(tx), e.id, audit.Event{Actor: who, Action: audit.ActionSignerReminded, IP: req.ip, UserAgent: req.agent, OccurredAt: s.now(),
		Metadata: map[string]any{"operation": "link_issued", "purpose": string(kind), "signer_id": p.id}})
	return link, exp, err
}

const deliveryPrefix = "VisiSign signing delivery "

type delivery struct {
	s    *Service
	next mail.Transport
}

// DeliveryTransport materializes links only in the message passed to the underlying
// transport. A retried delivery generates fresh bytes. Superseded deliveries are skipped.
func (s *Service) DeliveryTransport(next mail.Transport) mail.Transport { return delivery{s, next} }
func (d delivery) Send(ctx context.Context, m mail.Message) error {
	if m.Kind != mail.KindSigningRequest && m.Kind != mail.KindReminder {
		return d.next.Send(ctx, m)
	}
	header, body, ok := strings.Cut(m.Text, "\n")
	gen, marked := strings.CutPrefix(header, deliveryPrefix)
	if !ok || !marked || len(gen) != 36 {
		return errors.New("signing: invalid outbox delivery reference")
	}
	var raw string
	err := d.s.db.InTx(ctx, func(tx *store.Tx) error {
		var eid, sid string
		err := tx.QueryRowContext(ctx, `SELECT p.envelope_id,p.id FROM signer_links l JOIN signers p ON p.id=l.signer_id WHERE l.generation=?`, gen).Scan(&eid, &sid)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		e, err := load(ctx, tx, eid)
		if err != nil {
			return err
		}
		if !e.active(d.s.now()) {
			return nil
		}
		p, err := checkTurn(ctx, tx, e, sid)
		if errors.Is(err, turn) {
			return nil
		}
		if err != nil {
			return err
		}
		if p.to.Email != m.To.Email {
			return errors.New("signing: delivery recipient mismatch")
		}
		raw = token()
		res, err := tx.ExecContext(ctx, "UPDATE signer_links SET token_hash=? WHERE generation=? AND expires_at>?", hash(raw), gen, d.s.now())
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			raw = ""
			return nil
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM signer_sessions WHERE generation=?", gen)
		return err
	})
	if err != nil {
		return errors.New("signing: preparing mail delivery failed")
	}
	if raw == "" {
		return nil
	}
	marker := "/sign/pending-" + gen
	m.Text = strings.ReplaceAll(body, marker, "/sign/"+raw)
	m.HTML = strings.ReplaceAll(m.HTML, marker, "/sign/"+raw)
	if err = d.next.Send(ctx, m); err != nil {
		return errors.New("signing: mail delivery failed")
	}
	return nil
}

func signerCookie(value string, embedded bool) *http.Cookie {
	c := &http.Cookie{Name: cookieName, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	if embedded {
		c.SameSite, c.Partitioned = http.SameSiteNoneMode, true
	}
	return c
}

func (s *Service) exchange(w http.ResponseWriter, r *http.Request) {
	target := "/sign?error=link_invalid"
	if s.StartSession(w, r, r.PathValue("token"), false) {
		target = "/sign"
	}
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusSeeOther)
}

// StartSession exchanges a signing link token for a signer session, as following the link
// does: it sets the signer session cookie on w and reports true. Otherwise it clears any signer
// cookie the browser holds (so it cannot go on signing another envelope) and reports false.
// Either way the response is marked no-store and no-referrer; the caller writes the rest.
//
// An embedded session's cookie is Partitioned and SameSite=None so the signing pages work in a
// third-party iframe; the caller serves the framed page and its framing policy.
func (s *Service) StartSession(w http.ResponseWriter, r *http.Request, raw string, embedded bool) bool {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	if len(raw) == 43 {
		var session string
		var expiry time.Time
		ctx := r.Context()
		err := s.db.InTx(ctx, func(tx *store.Tx) error {
			var eid, sid, gen string
			h := hash(raw)
			err := tx.QueryRowContext(ctx, `SELECT p.envelope_id,p.id FROM signer_links l JOIN signers p ON p.id=l.signer_id WHERE l.token_hash=?`, h).Scan(&eid, &sid)
			if err != nil {
				return err
			}
			e, err := load(ctx, tx, eid)
			if err != nil {
				return err
			}
			now := s.now()
			if !e.active(now) {
				return invalid
			}
			if _, err = checkTurn(ctx, tx, e, sid); err != nil {
				return err
			}
			if err = tx.QueryRowContext(ctx, "SELECT generation,expires_at FROM signer_links WHERE signer_id=? AND token_hash=? AND expires_at>?", sid, h, now).Scan(&gen, &expiry); err != nil {
				return err
			}
			session = token()
			_, err = tx.ExecContext(ctx, "INSERT INTO signer_sessions(id,generation,idle_until,consent_record) VALUES(?,?,?,?)", hash(session), gen, now.Add(2*time.Hour), consentText+store.NewID()+".")
			return err
		})
		if err == nil {
			cookie := signerCookie(session, embedded)
			cookie.Expires = expiry
			http.SetCookie(w, cookie)
			return true
		}
	}
	// An invalid navigation must not leave the browser signing a different
	// envelope under a previously exchanged cookie.
	if _, err := r.Cookie(cookieName); err == nil {
		cookie := signerCookie("", embedded)
		cookie.MaxAge = -1
		http.SetCookie(w, cookie)
	}
	return false
}
