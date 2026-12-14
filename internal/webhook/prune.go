package webhook

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/store"
)

const pruneKind = "webhook.prune"

// RegisterPruning installs and seeds the daily cleanup before the queue starts.
func (s *Service) RegisterPruning(ctx context.Context, q *jobs.Queue, retention time.Duration) error {
	if retention <= 0 {
		return errors.New("webhook retention must be positive")
	}
	if err := q.Register(pruneKind, func(ctx context.Context, j jobs.Job) error {
		return s.schedulePrune(ctx, j.ID, store.Now(), retention)
	}); err != nil {
		return err
	}
	return s.schedulePrune(ctx, "", store.Now(), retention)
}

// The singleton row fences restarts and retries. A cleanup and its successor
// commit together, so a worker can be interrupted at any point.
func (s *Service) schedulePrune(ctx context.Context, previous string, now time.Time, retention time.Duration) error {
	return s.db.InTx(ctx, func(tx *store.Tx) error {
		query := "SELECT coalesce(prune_job_id,'') FROM webhook_schedule WHERE singleton=1"
		if tx.Dialect() == store.Postgres {
			query += " FOR UPDATE"
		}
		var current string
		if err := tx.QueryRowContext(ctx, query).Scan(&current); err != nil {
			return err
		}
		at := now
		if previous != "" {
			if previous != current {
				return nil
			}
			cutoff := now.Add(-retention)
			// Deleting the parent cascades to its attempts. An old event may
			// have been delivered recently, or may still be awaiting a retry.
			if _, err := tx.ExecContext(ctx, `DELETE FROM webhook_deliveries
				WHERE finished AND occurred_at<? AND NOT EXISTS (
					SELECT 1 FROM webhook_attempts a WHERE a.delivery_id=webhook_deliveries.id AND a.started_at>=?
				)`, cutoff, cutoff); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM completion_downloads WHERE expires_at<=?", now); err != nil {
				return err
			}
			at = now.Add(24 * time.Hour)
		} else if current != "" {
			var active bool
			if err := tx.QueryRowContext(ctx, "SELECT done_at IS NULL AND dead_at IS NULL FROM jobs WHERE id=?", current).Scan(&active); err != nil || active {
				return err
			}
		}
		id, err := jobs.Enqueue(ctx, tx, pruneKind, nil, jobs.EnqueueOptions{RunAt: at, MaxAttempts: math.MaxInt32})
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE webhook_schedule SET prune_job_id=? WHERE singleton=1", id)
		return err
	})
}
