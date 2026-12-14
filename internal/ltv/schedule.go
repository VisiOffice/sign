package ltv

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"time"

	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/store"
)

const tickKind = "ltv.renew_tick"
const renewKind = "ltv.renew"

func (s *Service) Register(q *jobs.Queue) error {
	if !s.enabled() {
		return nil
	}
	if err := q.Register(tickKind, s.tick); err != nil {
		return err
	}
	return q.Register(renewKind, s.renewJob)
}

func (s *Service) Start(ctx context.Context) error {
	if !s.enabled() {
		return nil
	}
	if s.hash == 0 || s.cfg.LTV.RenewalWindow <= 0 {
		return errors.New("invalid LTV renewal configuration")
	}
	return s.schedule(ctx, "")
}

func (s *Service) tick(ctx context.Context, j jobs.Job) error {
	return s.schedule(ctx, j.ID)
}

// The singleton lock makes selecting work and arming tomorrow's tick one
// transaction, including across restarts, concurrent instances and replays.
func (s *Service) schedule(ctx context.Context, previous string) error {
	return s.db.InTx(ctx, func(tx *store.Tx) error {
		q := "SELECT job_id FROM ltv_schedule WHERE singleton=1"
		if tx.Dialect() == store.Postgres {
			q += " FOR UPDATE"
		}
		var current sql.NullString
		if err := tx.QueryRowContext(ctx, q).Scan(&current); err != nil {
			return err
		}
		at := s.now()
		if previous == "" && current.Valid {
			var active bool
			if err := tx.QueryRowContext(ctx, "SELECT done_at IS NULL AND dead_at IS NULL FROM jobs WHERE id=?", current.String).Scan(&active); err != nil {
				return err
			}
			if active {
				return nil
			}
		}
		if previous != "" {
			if current.String != previous {
				return nil
			}
			if err := s.enqueueDue(ctx, tx, at); err != nil {
				return err
			}
			at = at.Add(24 * time.Hour)
		}
		id, err := jobs.Enqueue(ctx, tx, tickKind, nil, jobs.EnqueueOptions{RunAt: at, MaxAttempts: math.MaxInt32})
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE ltv_schedule SET job_id=? WHERE singleton=1", id)
		return err
	})
}

type work struct {
	ID       string `json:"envelope_id"`
	Sequence int    `json:"sequence"`
}

func (s *Service) enqueueDue(ctx context.Context, tx *store.Tx, at time.Time) error {
	rows, err := tx.QueryContext(ctx, `SELECT d.envelope_id,d.sequence FROM ltv_documents d
		JOIN envelopes e ON e.id=d.envelope_id LEFT JOIN jobs j ON j.id=d.job_id
		WHERE e.status='completed' AND e.deleted_at IS NULL
		AND (d.job_id IS NULL OR j.dead_at IS NOT NULL OR j.done_at IS NOT NULL)
		AND (d.expires_at IS NULL OR d.expires_at<=? OR d.imprint_bits<?
		     OR EXISTS (SELECT 1 FROM ltv_pending p WHERE p.envelope_id=d.envelope_id))`, at.Add(s.cfg.LTV.RenewalWindow), s.hash.Size()*8)
	if err != nil {
		return err
	}
	defer rows.Close()
	var due []work
	for rows.Next() {
		var w work
		if err := rows.Scan(&w.ID, &w.Sequence); err != nil {
			return err
		}
		due = append(due, w)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, w := range due {
		id, err := jobs.Enqueue(ctx, tx, renewKind, w, jobs.EnqueueOptions{})
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE ltv_documents SET job_id=? WHERE envelope_id=?", id, w.ID); err != nil {
			return err
		}
	}
	return nil
}
