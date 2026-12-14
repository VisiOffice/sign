package server

import (
	"context"
	"fmt"
	"time"

	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
)

// purgeEvery is how often mail.purge runs.
const purgeEvery = 24 * time.Hour

// RegisterMail registers the outbox's handlers on q. mail.purge re-schedules itself to run
// again a day later, so one SchedulePurge at startup keeps it running daily.
func RegisterMail(q *jobs.Queue, db *store.DB, o *mail.Outbox) error {
	if err := q.Register(mail.JobKindSend, o.HandleSend); err != nil {
		return err
	}
	return q.Register(mail.JobKindPurge, func(ctx context.Context, j jobs.Job) error {
		if _, err := db.ExecContext(ctx, "DELETE FROM webauthn_challenges WHERE expires_at <= ?", store.Now()); err != nil {
			return fmt.Errorf("purging expired passkey challenges: %w", err)
		}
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
