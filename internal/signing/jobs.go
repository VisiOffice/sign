package signing

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
)

type jobData struct {
	Envelope string `json:"envelope_id"`
	Signer   string `json:"signer_id,omitempty"`
}

// Register installs the envelope and maintenance workers before the queue starts.
func (s *Service) Register(q *jobs.Queue) error {
	for _, kind := range []string{"envelope.notify_signers", "envelope.voided", "signing.signed", "signing.maintain"} {
		if err := q.Register(kind, s.envelopeJob); err != nil {
			return err
		}
	}
	return q.Register("signing.tick", s.tick)
}

func (s *Service) envelopeJob(ctx context.Context, j jobs.Job) error {
	var data jobData
	if json.Unmarshal(j.Payload, &data) != nil || data.Envelope == "" || (j.Kind == "signing.signed" && data.Signer == "") {
		return jobs.Permanent(errors.New("signing: invalid envelope job"))
	}
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		e, err := load(ctx, tx, data.Envelope)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		ps, err := recipients(ctx, tx, e.id)
		if err != nil {
			return err
		}
		switch j.Kind {
		case "envelope.voided":
			if e.status != "voided" {
				return nil
			}
			return s.notifyVoided(ctx, tx, e, ps)
		case "signing.maintain":
			return s.maintain(ctx, tx, e, ps)
		case "signing.signed":
			for _, p := range ps {
				if p.id != data.Signer || p.signed == nil || p.signedNotice != nil {
					continue
				}
				msg, err := mail.SignerCompleted(mail.SignerCompletedData{To: p.to, DocumentTitle: e.title, SignedAt: *p.signed, WaitingForOthers: len(current(e, ps)) > 0})
				if err != nil {
					return err
				}
				if _, err = mail.Enqueue(ctx, tx, msg); err != nil {
					return err
				}
				if _, err = tx.ExecContext(ctx, "UPDATE signers SET signed_notice_at=? WHERE id=?", s.now(), p.id); err != nil {
					return err
				}
			}
		}
		if !e.active(s.now()) {
			return nil
		}
		for _, p := range current(e, ps) {
			if p.urlDelivery || p.issued != nil {
				continue
			}
			if _, _, err = s.issue(ctx, tx, e, p, invitation, audit.Actor{Kind: audit.ActorSystem}, evidence{}); err != nil {
				return err
			}
		}
		// A draft can already be fully self-signed when the sender presses Send.
		// Normal completions enqueue this same ID in the signature transaction.
		for _, p := range ps {
			if !isCC(p) && p.status != "signed" {
				return nil
			}
		}
		now := s.now()
		payload, _ := json.Marshal(jobData{Envelope: e.id})
		_, err = tx.ExecContext(ctx, `INSERT INTO jobs(id,kind,payload,run_at,max_attempts,created_at)
			VALUES(?,'envelope.finalize',?,?,10,?) ON CONFLICT(id) DO NOTHING`,
			"envelope.finalize:"+e.id, string(payload), now, now)
		return err
	})
	if err != nil {
		return errors.New("signing: envelope job failed")
	}
	return nil
}

func (s *Service) notifyVoided(ctx context.Context, tx *store.Tx, e envelopeState, ps []recipient) error {
	for _, p := range ps {
		if p.notified == nil || p.voidNotice != nil {
			continue
		}
		var when time.Time
		if e.voided != nil {
			when = *e.voided
		}
		msg, err := mail.Voided(mail.VoidedData{To: p.to, DocumentTitle: e.title, SenderName: e.sender.Name, VoidedAt: when, Reason: e.voidReason})
		if err != nil {
			return err
		}
		if _, err = mail.Enqueue(ctx, tx, msg); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE signers SET void_notice_at=? WHERE id=?", s.now(), p.id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) maintain(ctx context.Context, tx *store.Tx, e envelopeState, ps []recipient) error {
	if e.status != "sent" {
		return nil
	}
	now := s.now()
	if !e.active(now) {
		// The last signature has already committed. Its finalize worker can run after expiry.
		pending := false
		for _, p := range ps {
			if !isCC(p) && p.status != "signed" {
				pending = true
				break
			}
		}
		if !pending {
			return nil
		}
		if _, err := tx.ExecContext(ctx, "UPDATE envelopes SET status='expired',updated_at=? WHERE id=?", now, e.id); err != nil {
			return err
		}
		if err := s.record(ctx, tx, e.id, "", audit.ActionEnvelopeExpired, evidence{}, nil); err != nil {
			return err
		}
		if e.sender.Email == "" {
			return nil
		}
		msg, err := mail.Expired(mail.ExpiredData{To: e.sender, DocumentTitle: e.title, ExpiredAt: *e.expires})
		if err != nil {
			return err
		}
		_, err = mail.Enqueue(ctx, tx, msg)
		return err
	}
	if e.interval == 0 || e.maximum == 0 {
		return nil
	}
	for _, p := range current(e, ps) {
		if p.urlDelivery || p.issued == nil || p.reminders >= e.maximum || now.Before(p.issued.AddDate(0, 0, e.interval)) {
			continue
		}
		if _, _, err := s.issue(ctx, tx, e, p, reminder, audit.Actor{Kind: audit.ActorSystem}, evidence{}); err != nil {
			return err
		}
	}
	return nil
}

// Start seeds the recurring tick, due at once on the queue's clock. The schedule row
// serializes concurrent starts and fences a replayed tick from scheduling a second successor.
func (s *Service) Start(ctx context.Context) error {
	return s.db.InTx(ctx, func(tx *store.Tx) error { return s.schedule(ctx, tx, "", time.Time{}) })
}

func (s *Service) schedule(ctx context.Context, tx *store.Tx, previous string, at time.Time) error {
	query := "SELECT coalesce(job_id,'') FROM signing_schedule WHERE singleton=1"
	if tx.Dialect() == store.Postgres {
		query += " FOR UPDATE"
	}
	var existing string
	if err := tx.QueryRowContext(ctx, query).Scan(&existing); err != nil {
		return err
	}
	if previous != "" && existing != previous {
		return nil
	}
	if previous == "" && existing != "" {
		var active bool
		if err := tx.QueryRowContext(ctx, "SELECT done_at IS NULL AND dead_at IS NULL FROM jobs WHERE id=?", existing).Scan(&active); err != nil {
			return err
		}
		if active {
			return nil
		}
	}
	id, err := jobs.Enqueue(ctx, tx, "signing.tick", nil, jobs.EnqueueOptions{RunAt: at, MaxAttempts: math.MaxInt32})
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "UPDATE signing_schedule SET job_id=? WHERE singleton=1", id)
	return err
}

func (s *Service) tick(ctx context.Context, j jobs.Job) error {
	var owner string
	if err := s.db.QueryRowContext(ctx, "SELECT coalesce(job_id,'') FROM signing_schedule WHERE singleton=1").Scan(&owner); err != nil {
		return err
	}
	if owner == "" || owner != j.ID {
		return nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM envelopes WHERE status='sent' AND deleted_at IS NULL AND
		(expires_at<=? OR (reminder_interval_days>0 AND reminder_max>0)) ORDER BY id`, s.now())
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		payload, _ := json.Marshal(jobData{Envelope: id})
		if err = s.envelopeJob(ctx, jobs.Job{Kind: "signing.maintain", Payload: payload}); err != nil {
			// Isolate a bad envelope from the recurring schedule and other envelopes.
			if _, err = jobs.Enqueue(ctx, s.db, "signing.maintain", json.RawMessage(payload), jobs.EnqueueOptions{}); err != nil {
				return err
			}
		}
	}
	return s.db.InTx(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM signer_sessions WHERE idle_until<=?", s.now()); err != nil {
			return err
		}
		return s.schedule(ctx, tx, j.ID, s.now().Add(time.Hour))
	})
}
