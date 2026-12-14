package server

import (
	"context"
	"fmt"
	"time"

	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
)

// Lifetimes shown in sign-in and invite emails. They match internal/auth's token lifetimes.
const (
	signInLinkTTL = 15 * time.Minute
	inviteTTL     = 7 * 24 * time.Hour
)

// purgeEvery is how often mail.purge runs.
const purgeEvery = 24 * time.Hour

// LinkMailer sends internal/auth's emails through the mail outbox: each is written to
// mail_outbox and delivered by the job queue, with retries. It implements auth.LinkMailer and
// auth.InviteMailer. The URLs carry one-time tokens; they are stored in the outbox body (purged
// after mail.BodyRetention) and never logged.
type LinkMailer struct {
	DB *store.DB
	// Branding names the product and organisation in the emails.
	Branding mail.Branding
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

func (m *LinkMailer) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// SendSignInLink queues a one-time sign-in link email.
func (m *LinkMailer) SendSignInLink(ctx context.Context, toEmail, url string) error {
	msg, err := mail.SignInLink(mail.SignInLinkData{
		To:        mail.Address{Email: toEmail},
		Branding:  m.Branding,
		SignInURL: url,
		ExpiresIn: signInLinkTTL,
		ExpiresAt: m.now().Add(signInLinkTTL),
	})
	if err != nil {
		return fmt.Errorf("building sign-in email: %w", err)
	}
	if _, err := mail.Enqueue(ctx, m.DB, msg); err != nil {
		return fmt.Errorf("queueing sign-in email: %w", err)
	}
	return nil
}

// SendInvite queues an invitation to join an organisation.
func (m *LinkMailer) SendInvite(ctx context.Context, toEmail, orgName, url string) error {
	b := m.Branding
	if orgName != "" {
		b.OrganizationName = orgName
	}
	msg, err := mail.Invite(mail.InviteData{
		To:        mail.Address{Email: toEmail},
		Branding:  b,
		AcceptURL: url,
		ExpiresAt: m.now().Add(inviteTTL),
	})
	if err != nil {
		return fmt.Errorf("building invite email: %w", err)
	}
	if _, err := mail.Enqueue(ctx, m.DB, msg); err != nil {
		return fmt.Errorf("queueing invite email: %w", err)
	}
	return nil
}

// RegisterMail registers the outbox's handlers on q. mail.purge re-schedules itself to run
// again a day later, so one SchedulePurge at startup keeps it running daily.
func RegisterMail(q *jobs.Queue, db *store.DB, o *mail.Outbox) error {
	if err := q.Register(mail.JobKindSend, o.HandleSend); err != nil {
		return err
	}
	return q.Register(mail.JobKindPurge, func(ctx context.Context, j jobs.Job) error {
		if err := o.HandlePurge(ctx, j); err != nil {
			return err
		}
		return schedulePurge(ctx, db, store.Now().Add(purgeEvery), j.ID)
	})
}

// SchedulePurge makes sure a mail.purge job is pending, queueing one to run at `at` if none is.
func SchedulePurge(ctx context.Context, db *store.DB, at time.Time) error {
	return schedulePurge(ctx, db, at, "")
}

// schedulePurge queues a mail.purge job unless one other than except is pending. Two
// instances racing may both queue one; purging twice is harmless.
func schedulePurge(ctx context.Context, db *store.DB, at time.Time, except string) error {
	return db.InTx(ctx, func(tx *store.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM jobs WHERE kind = ? AND done_at IS NULL AND dead_at IS NULL AND id <> ?`,
			mail.JobKindPurge, except).Scan(&n); err != nil {
			return fmt.Errorf("checking for a pending mail.purge: %w", err)
		}
		if n > 0 {
			return nil
		}
		_, err := jobs.Enqueue(ctx, tx, mail.JobKindPurge, nil, jobs.EnqueueOptions{RunAt: at})
		return err
	})
}
