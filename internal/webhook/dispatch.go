package webhook

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/store"
)

// Job kinds this package runs.
const (
	jobDispatch = "webhook.dispatch"
	jobDeliver  = "webhook.deliver"
)

// dispatchBatch bounds the envelopes and completions one dispatcher run reads.
const dispatchBatch = 100

// dispatchInterval is how long the dispatcher waits when it has caught up.
const dispatchInterval = 3 * time.Second

// Register installs the dispatcher and delivery workers before the queue starts.
func (s *Service) Register(q *jobs.Queue) error {
	if err := q.Register(jobDispatch, s.dispatch); err != nil {
		return err
	}
	return q.Register(jobDeliver, s.deliver)
}

// Start seeds the recurring dispatcher. Calling it again, or from another process, while a
// dispatcher job is live does nothing.
func (s *Service) Start(ctx context.Context) error                { return s.tick(ctx, "") }
func (s *Service) dispatch(ctx context.Context, j jobs.Job) error { return s.tick(ctx, j.ID) }

// tick runs one dispatcher pass (when previous is the scheduled job) and schedules the next.
// The schedule row fences a replayed job from scheduling a second successor.
func (s *Service) tick(ctx context.Context, previous string) error {
	at := store.Now()
	if previous != "" {
		var owner string
		if err := s.db.QueryRowContext(ctx, "SELECT coalesce(job_id,'') FROM webhook_schedule WHERE singleton=1").Scan(&owner); err != nil {
			return err
		}
		if owner != previous {
			return nil
		}
		full, err := s.collect(ctx)
		if err != nil {
			return err
		}
		if !full {
			at = at.Add(dispatchInterval)
		}
	}
	return s.db.InTx(ctx, func(tx *store.Tx) error {
		query := "SELECT coalesce(job_id,'') FROM webhook_schedule WHERE singleton=1"
		if tx.Dialect() == store.Postgres {
			query += " FOR UPDATE"
		}
		var owner string
		if err := tx.QueryRowContext(ctx, query).Scan(&owner); err != nil {
			return err
		}
		if previous != "" && owner != previous {
			return nil
		}
		if previous == "" && owner != "" {
			var active bool
			if err := tx.QueryRowContext(ctx, "SELECT done_at IS NULL AND dead_at IS NULL FROM jobs WHERE id=?", owner).Scan(&active); err != nil {
				return err
			}
			if active {
				return nil
			}
		}
		id, err := jobs.Enqueue(ctx, tx, jobDispatch, nil, jobs.EnqueueOptions{RunAt: at, MaxAttempts: math.MaxInt32})
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE webhook_schedule SET job_id=? WHERE singleton=1", id)
		return err
	})
}

// actions maps the audit actions that become webhook events. Completion comes from finalize's
// outbox (webhook_events) instead, once both finished files are stored.
var actions = map[audit.Action]EventType{
	audit.ActionEnvelopeSent:    EventSent,
	audit.ActionSignerViewed:    EventViewed,
	audit.ActionSignerSigned:    EventSigned,
	audit.ActionSignerDeclined:  EventDeclined,
	audit.ActionEnvelopeExpired: EventExpired,
	audit.ActionEnvelopeVoided:  EventCancelled,
}

// pending is the undelivered events of one envelope.
type pending struct {
	org, envelope string
	seq           int64    // cursor to store once queued; 0 for a completion
	completion    string   // the webhook_events row to consume, for a completion
	events        []Event  // without SignatureRequest
	endpoints     []target // the org's enabled endpoints
}

type target struct {
	id      int64
	events  []EventType
	created time.Time
}

func (t target) wants(ev Event) bool {
	// An endpoint receives only events that happened after it was created.
	return t.created.Before(ev.CreatedAt.Truncate(time.Millisecond).Add(time.Millisecond)) &&
		(len(t.events) == 0 || slices.Contains(t.events, ev.Type))
}

// collect reads new audit events and completions, renders each affected envelope once (outside
// any transaction, through Render), then queues the deliveries, advances the cursors and
// consumes the completions in one transaction. It reports whether a batch was full.
func (s *Service) collect(ctx context.Context) (bool, error) {
	work, full, err := s.pending(ctx)
	if err != nil {
		return false, err
	}
	requests := make([]json.RawMessage, len(work))
	for i, p := range work {
		if !slices.ContainsFunc(p.events, func(ev Event) bool {
			return slices.ContainsFunc(p.endpoints, func(t target) bool { return t.wants(ev) })
		}) {
			continue
		}
		raw, err := s.render(ctx, p.org, p.envelope)
		if errors.Is(err, sql.ErrNoRows) || errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return false, err
		}
		requests[i] = raw
	}
	return full, s.db.InTx(ctx, func(tx *store.Tx) error {
		for i, p := range work {
			if requests[i] != nil {
				for _, ev := range p.events {
					ev.SignatureRequest = requests[i]
					for _, t := range p.endpoints {
						if !t.wants(ev) {
							continue
						}
						if _, err := queueEvent(ctx, tx, t.id, ev); err != nil {
							return err
						}
					}
				}
			}
			var err error
			if p.completion != "" {
				_, err = tx.ExecContext(ctx, "DELETE FROM webhook_events WHERE id=?", p.completion)
			} else {
				_, err = tx.ExecContext(ctx, "UPDATE webhook_cursors SET seq=? WHERE envelope_id=? AND seq<?", p.seq, p.envelope, p.seq)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// pending lists up to a batch of envelopes with unread audit events, and of completions whose
// envelope has none (so completed follows the envelope's other events).
func (s *Service) pending(ctx context.Context) ([]pending, bool, error) {
	var work []pending
	rows, err := s.db.QueryContext(ctx, `SELECT envelope_id,org_id,seq FROM webhook_cursors WHERE newest_seq>seq ORDER BY envelope_id LIMIT ?`, dispatchBatch)
	if err != nil {
		return nil, false, err
	}
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.envelope, &p.org, &p.seq); err != nil {
			rows.Close()
			return nil, false, err
		}
		work = append(work, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	full := len(work) == dispatchBatch
	trail := audit.NewSQLStore(s.db)
	for i := range work {
		p := &work[i]
		events, err := trail.List(ctx, p.envelope)
		if err != nil {
			return nil, false, err
		}
		from := p.seq
		for _, a := range events {
			if a.Seq <= from {
				continue
			}
			p.seq = a.Seq
			if kind, ok := actions[a.Action]; ok {
				p.events = append(p.events, Event{ID: "evt_" + a.ID, Type: kind, CreatedAt: a.OccurredAt})
			}
		}
	}
	rows, err = s.db.QueryContext(ctx, `SELECT w.id,w.org_id,w.envelope_id,w.created_at FROM webhook_events w
		WHERE w.event_type=? AND NOT EXISTS (SELECT 1 FROM webhook_cursors c WHERE c.envelope_id=w.envelope_id AND c.newest_seq>c.seq)
		ORDER BY w.created_at,w.id LIMIT ?`, EventCompleted, dispatchBatch)
	if err != nil {
		return nil, false, err
	}
	completions := 0
	for rows.Next() {
		var p pending
		ev := Event{Type: EventCompleted}
		if err := rows.Scan(&ev.ID, &p.org, &p.envelope, &ev.CreatedAt); err != nil {
			rows.Close()
			return nil, false, err
		}
		p.completion, p.events = ev.ID, []Event{ev}
		work = append(work, p)
		completions++
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	endpoints := map[string][]target{}
	for i := range work {
		org := work[i].org
		if _, ok := endpoints[org]; !ok {
			if endpoints[org], err = s.targets(ctx, org); err != nil {
				return nil, false, err
			}
		}
		work[i].endpoints = endpoints[org]
	}
	return work, full || completions == dispatchBatch, nil
}

func (s *Service) targets(ctx context.Context, org string) ([]target, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,events,created_at FROM webhook_endpoints WHERE org_id=? AND enabled ORDER BY id`, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []target
	for rows.Next() {
		var t target
		var raw []byte
		if err := rows.Scan(&t.id, &raw, &t.created); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &t.events); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// deliver makes one attempt of a delivery. The attempt is recorded before the request is sent,
// so a job the queue reclaims mid-request uses up that attempt rather than repeating it; the
// delivery id stays the same across attempts.
func (s *Service) deliver(ctx context.Context, j jobs.Job) error {
	var job attemptJob
	if json.Unmarshal(j.Payload, &job) != nil || job.Attempt < 1 || job.Attempt > MaxAttempts {
		return jobs.Permanent(errors.New("webhook: invalid delivery job"))
	}
	var ep Endpoint
	var ev Event
	var key string
	var endpointID int64
	started := store.Now()
	var claimed, interrupted bool
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		var count int
		var raw []byte
		query := `SELECT d.delivery_key,d.event_id,d.event_type,d.occurred_at,d.request_json,d.attempts,e.id,e.url,e.secret
			FROM webhook_deliveries d JOIN webhook_endpoints e ON e.id=d.endpoint_id WHERE d.id=? AND NOT d.finished AND e.enabled`
		if tx.Dialect() == store.Postgres {
			query += " FOR UPDATE OF d"
		}
		err := tx.QueryRowContext(ctx, query, job.ID).Scan(&key, &ev.ID, &ev.Type, &ev.CreatedAt, &raw, &count, &endpointID, &ep.URL, &ep.Secret)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		ev.SignatureRequest = raw
		if count == job.Attempt {
			// The queue reclaimed this job after the attempt began: its outcome is unknown.
			var ended bool
			if err := tx.QueryRowContext(ctx, "SELECT duration_ms IS NOT NULL FROM webhook_attempts WHERE delivery_id=? AND attempt=?", job.ID, count).Scan(&ended); err != nil {
				return err
			}
			interrupted = !ended
			return nil
		}
		if count != job.Attempt-1 {
			return nil
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO webhook_attempts(delivery_id,attempt,started_at) VALUES(?,?,?)", job.ID, job.Attempt, started); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE webhook_deliveries SET attempts=? WHERE id=?", job.Attempt, job.ID)
		claimed = err == nil
		return err
	})
	if err != nil || (!claimed && !interrupted) {
		return err
	}
	result := Result{Err: errors.New("delivery interrupted")}
	if claimed {
		result = s.client.Deliver(ctx, ep, key, ev)
	}
	return s.db.InTx(ctx, func(tx *store.Tx) error {
		// The endpoint row serializes the consecutive failure count across deliveries.
		query := "SELECT consecutive_failures,first_failure_at,enabled FROM webhook_endpoints WHERE id=?"
		if tx.Dialect() == store.Postgres {
			query += " FOR UPDATE"
		}
		var failures int
		var first *time.Time
		var enabled bool
		err := tx.QueryRowContext(ctx, query, endpointID).Scan(&failures, &first, &enabled)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE webhook_attempts SET http_status=?,duration_ms=? WHERE delivery_id=? AND attempt=? AND duration_ms IS NULL`,
			result.StatusCode, result.Duration.Milliseconds(), job.ID, job.Attempt)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		now := store.Now()
		if result.OK() {
			first, failures = nil, 0
		} else {
			failures++
			if first == nil {
				first = &now
			}
			enabled = enabled && !s.policy.ShouldDisable(failures, *first, now)
		}
		if _, err = tx.ExecContext(ctx, "UPDATE webhook_endpoints SET consecutive_failures=?,first_failure_at=?,last_delivery_at=?,enabled=? WHERE id=?",
			failures, first, now, enabled, endpointID); err != nil {
			return err
		}
		if delay, ok := RetryDelay(job.Attempt, rand.Float64()); ok && !result.OK() && enabled {
			return scheduleAttempt(ctx, tx, job.ID, job.Attempt+1, now.Add(delay))
		}
		_, err = tx.ExecContext(ctx, "UPDATE webhook_deliveries SET finished=TRUE WHERE id=?", job.ID)
		return err
	})
}
