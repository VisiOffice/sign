package drive

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/store"
)

const tickKind = "drive.export_tick"

// Register installs the enabled export worker before the queue starts.
func (s *Service) Register(q *jobs.Queue) error {
	if s.client == nil {
		return nil
	}
	return q.Register(tickKind, s.tick)
}

// Start seeds the recurring schedule, including after a restart.
func (s *Service) Start(ctx context.Context) error {
	if s.client == nil {
		return nil
	}
	return s.schedule(ctx, "", store.Now())
}

// A replay can advance the schedule only while it owns the singleton row.
func (s *Service) schedule(ctx context.Context, previous string, at time.Time) error {
	return s.db.InTx(ctx, func(tx *store.Tx) error {
		query := "SELECT COALESCE(job_id,'') FROM drive_schedule WHERE singleton=1"
		if tx.Dialect() == store.Postgres {
			query += " FOR UPDATE"
		}
		var current string
		if err := tx.QueryRowContext(ctx, query).Scan(&current); err != nil {
			return err
		}
		if previous != "" && previous != current {
			return nil
		}
		if previous == "" && current != "" {
			var active bool
			if err := tx.QueryRowContext(ctx, "SELECT done_at IS NULL AND dead_at IS NULL FROM jobs WHERE id=?", current).Scan(&active); err != nil {
				return err
			}
			if active {
				return nil
			}
		}
		id, err := jobs.Enqueue(ctx, tx, tickKind, nil, jobs.EnqueueOptions{RunAt: at, MaxAttempts: math.MaxInt32})
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE drive_schedule SET job_id=? WHERE singleton=1", id)
		return err
	})
}

func (s *Service) tick(ctx context.Context, j jobs.Job) error {
	var owner string
	if err := s.db.QueryRowContext(ctx, "SELECT COALESCE(job_id,'') FROM drive_schedule WHERE singleton=1").Scan(&owner); err != nil {
		return errors.New("drive: reading tick schedule")
	}
	if owner != j.ID || owner == "" {
		return nil
	}
	nextTick := store.Now().Add(time.Minute)
	if err := s.exportDue(ctx, nextTick); err != nil {
		return errors.New("drive: processing export records")
	}
	if err := s.schedule(ctx, j.ID, nextTick); err != nil {
		return errors.New("drive: scheduling next tick")
	}
	return nil
}
