// Package jobs is a small database-backed job queue: mail outbox, reminders, expiry, finalize.
//
// A job is claimed by setting a lease (locked_until) and bumping attempts in one statement.
// While the handler runs, the lease is renewed; if the process dies, the lease runs out and
// another worker picks the job up again. A failed job is retried with exponential backoff and
// marked dead (dead_at) after max_attempts. Postgres claims with FOR UPDATE SKIP LOCKED so many
// workers and many instances can share the table; SQLite runs a single worker.
//
// Every write after a claim is fenced on (id, attempts), so a worker that lost its lease cannot
// overwrite the result of the worker that took the job over.
//
// Handlers must be idempotent: a job can run more than once (after a crash or a lost lease).
// Error messages are stored in last_error and logged, so they must not contain secrets.
package jobs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strings"
	"sync"
	"time"

	"github.com/VisiOffice/sign/internal/store"
)

// Job is what a handler receives.
type Job struct {
	ID          string
	Kind        string
	Payload     json.RawMessage
	Attempt     int // 1 on the first run
	MaxAttempts int
}

// Handler runs a job. Returning nil marks it done; an error schedules a retry, or marks it dead
// after the last attempt or when the error is Permanent. ctx is cancelled if the queue is
// stopped hard or the lease is lost.
type Handler func(ctx context.Context, job Job) error

type permanentError struct{ err error }

func (p permanentError) Error() string { return p.err.Error() }
func (p permanentError) Unwrap() error { return p.err }

// Permanent wraps err so the job is marked dead at once instead of retried.
func Permanent(err error) error { return permanentError{err} }

// Options tune the queue. Zero values take the defaults shown.
type Options struct {
	Workers      int           // 4; always 1 on SQLite
	PollInterval time.Duration // 1s: how often idle workers look for due jobs
	Lease        time.Duration // 5m: how long a claim lasts without renewal
	BaseBackoff  time.Duration // 10s: delay before the first retry, doubling each time
	MaxBackoff   time.Duration // 1h
	Logger       *slog.Logger  // slog.Default()
}

// EnqueueOptions control one job.
type EnqueueOptions struct {
	RunAt       time.Time // when to run; zero means now
	MaxAttempts int       // 10
}

// DefaultMaxAttempts is used when EnqueueOptions.MaxAttempts is zero.
const DefaultMaxAttempts = 10

const maxErrorLen = 2000

// Queue runs registered handlers for due jobs.
type Queue struct {
	db   *store.DB
	opts Options
	log  *slog.Logger

	mu       sync.Mutex
	handlers map[string]Handler
	started  bool

	wake     chan struct{}
	stopCh   chan struct{}
	stopOnce sync.Once
	hardCtx  context.Context // cancelled to abort running handlers
	hardStop context.CancelFunc
	wg       sync.WaitGroup
}

// New returns a queue on db. Register handlers, then Start it.
func New(db *store.DB, opts Options) *Queue {
	if opts.Workers <= 0 {
		opts.Workers = 4
	}
	if db.Dialect() == store.SQLite {
		opts.Workers = 1
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = time.Second
	}
	if opts.Lease <= 0 {
		opts.Lease = 5 * time.Minute
	}
	if opts.BaseBackoff <= 0 {
		opts.BaseBackoff = 10 * time.Second
	}
	if opts.MaxBackoff <= 0 {
		opts.MaxBackoff = time.Hour
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	hardCtx, hardStop := context.WithCancel(context.Background())
	return &Queue{
		db:       db,
		opts:     opts,
		log:      opts.Logger.With("component", "jobs"),
		handlers: map[string]Handler{},
		wake:     make(chan struct{}, 1),
		stopCh:   make(chan struct{}),
		hardCtx:  hardCtx,
		hardStop: hardStop,
	}
}

// Register sets the handler for a kind. It must be called before Start.
func (q *Queue) Register(kind string, h Handler) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	switch {
	case q.started:
		return errors.New("jobs: Register after Start")
	case kind == "" || h == nil:
		return errors.New("jobs: Register needs a kind and a handler")
	case q.handlers[kind] != nil:
		return fmt.Errorf("jobs: kind %q already registered", kind)
	}
	q.handlers[kind] = h
	return nil
}

// Enqueue adds a job. payload is marshalled to JSON (json.RawMessage is stored as is).
func (q *Queue) Enqueue(ctx context.Context, kind string, payload any, opts EnqueueOptions) (string, error) {
	id, err := Enqueue(ctx, q.db, kind, payload, opts)
	if err == nil {
		q.poke()
	}
	return id, err
}

// Enqueue adds a job through any store.Querier, typically a *store.Tx so the job is created
// atomically with the change that needs it (outbox pattern). Workers find it within one poll
// interval.
func Enqueue(ctx context.Context, db store.Querier, kind string, payload any, opts EnqueueOptions) (string, error) {
	if kind == "" {
		return "", errors.New("jobs: enqueue: empty kind")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("jobs: enqueue %s: encoding payload: %w", kind, err)
	}
	if payload == nil {
		body = []byte("{}")
	}
	now := store.Now()
	runAt := opts.RunAt
	if runAt.IsZero() {
		runAt = now
	}
	maxAttempts := opts.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = DefaultMaxAttempts
	}
	id := store.NewID()
	_, err = db.ExecContext(ctx,
		`INSERT INTO jobs (id, kind, payload, run_at, attempts, max_attempts, created_at) VALUES (?, ?, ?, ?, 0, ?, ?)`,
		id, kind, string(body), runAt.UTC(), maxAttempts, now)
	if err != nil {
		return "", fmt.Errorf("jobs: enqueue %s: %w", kind, err)
	}
	return id, nil
}

func (q *Queue) poke() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// Start launches the workers. They stop when Stop is called or ctx is cancelled (a cancelled
// ctx stops claiming new jobs; running handlers finish unless Stop's deadline passes).
func (q *Queue) Start(ctx context.Context) error {
	q.mu.Lock()
	if q.started {
		q.mu.Unlock()
		return errors.New("jobs: already started")
	}
	q.started = true
	kinds := make([]string, 0, len(q.handlers))
	for k := range q.handlers {
		kinds = append(kinds, k)
	}
	q.mu.Unlock()

	go func() {
		select {
		case <-ctx.Done():
			q.stopOnce.Do(func() { close(q.stopCh) })
		case <-q.stopCh:
		}
	}()
	for i := range q.opts.Workers {
		q.wg.Add(1)
		go q.worker(i, kinds)
	}
	q.log.Info("job queue started", "workers", q.opts.Workers, "kinds", kinds)
	return nil
}

// Stop stops claiming jobs and waits for running handlers to finish. If ctx ends first, running
// handlers' contexts are cancelled, Stop waits briefly for them to return, and returns ctx's
// error; their jobs are retried after the lease runs out.
func (q *Queue) Stop(ctx context.Context) error {
	q.stopOnce.Do(func() { close(q.stopCh) })
	done := make(chan struct{})
	go func() { q.wg.Wait(); close(done) }()
	select {
	case <-done:
		q.hardStop()
		return nil
	case <-ctx.Done():
		q.hardStop()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			q.log.Warn("job handlers still running after stop deadline")
		}
		return fmt.Errorf("jobs: stop: %w", ctx.Err())
	}
}

func (q *Queue) worker(n int, kinds []string) {
	defer q.wg.Done()
	if len(kinds) == 0 {
		<-q.stopCh
		return
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-q.stopCh:
			return
		default:
		}
		ran, err := q.runOne(kinds)
		if err != nil {
			q.log.Error("claiming job", "worker", n, "err", err)
		}
		if ran {
			continue // look for more work at once
		}
		timer.Reset(q.opts.PollInterval)
		select {
		case <-q.stopCh:
			return
		case <-q.wake:
		case <-timer.C:
		}
	}
}

// runOne claims and runs one due job. It reports whether a job was run.
func (q *Queue) runOne(kinds []string) (bool, error) {
	// Claims use a context that survives Stop so a claim is never half-done.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := q.reapLost(ctx); err != nil {
		return false, err
	}
	job, ok, err := q.claim(ctx, kinds)
	if err != nil || !ok {
		return false, err
	}
	q.run(job)
	return true, nil
}

// reapLost marks dead the jobs whose final attempt lost its lease (the worker crashed or hung).
func (q *Queue) reapLost(ctx context.Context) error {
	now := store.Now()
	_, err := q.db.ExecContext(ctx, `UPDATE jobs SET dead_at = ?, locked_until = NULL,
		last_error = 'lease expired during the final attempt (worker crashed or timed out)'
		WHERE done_at IS NULL AND dead_at IS NULL AND attempts >= max_attempts
		AND locked_until IS NOT NULL AND locked_until < ?`, now, now)
	if err != nil {
		return fmt.Errorf("reaping lost jobs: %w", err)
	}
	return nil
}

func (q *Queue) claim(ctx context.Context, kinds []string) (Job, bool, error) {
	now := store.Now()
	placeholders := strings.TrimSuffix(strings.Repeat("?, ", len(kinds)), ", ")
	lockClause, payloadCol := "", "payload"
	if q.db.Dialect() == store.Postgres {
		lockClause, payloadCol = " FOR UPDATE SKIP LOCKED", "payload::text"
	}
	query := `UPDATE jobs SET attempts = attempts + 1, locked_until = ?
		WHERE id = (
			SELECT id FROM jobs
			WHERE done_at IS NULL AND dead_at IS NULL AND attempts < max_attempts
			AND run_at <= ? AND (locked_until IS NULL OR locked_until < ?)
			AND kind IN (` + placeholders + `)
			ORDER BY run_at
			LIMIT 1` + lockClause + `
		)
		RETURNING id, kind, ` + payloadCol + `, attempts, max_attempts`
	args := []any{now.Add(q.opts.Lease), now, now}
	for _, k := range kinds {
		args = append(args, k)
	}
	var (
		j       Job
		payload string
	)
	err := q.db.QueryRowContext(ctx, query, args...).Scan(&j.ID, &j.Kind, &payload, &j.Attempt, &j.MaxAttempts)
	if errors.Is(err, sql.ErrNoRows) {
		return Job{}, false, nil
	}
	if err != nil {
		return Job{}, false, fmt.Errorf("claiming job: %w", err)
	}
	j.Payload = json.RawMessage(payload)
	return j, true, nil
}

func (q *Queue) run(j Job) {
	q.mu.Lock()
	h := q.handlers[j.Kind]
	q.mu.Unlock()

	ctx, cancel := context.WithCancel(q.hardCtx)
	defer cancel()
	log := q.log.With("job_id", j.ID, "kind", j.Kind, "attempt", j.Attempt)

	// Renew the lease while the handler runs; cancel the handler if the lease is lost.
	hbDone := make(chan struct{})
	go func() {
		defer close(hbDone)
		t := time.NewTicker(q.opts.Lease / 3)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				owned, err := q.renew(j)
				if err != nil {
					log.Warn("renewing job lease", "err", err)
					continue
				}
				if !owned {
					log.Warn("job lease lost; cancelling handler")
					cancel()
					return
				}
			}
		}
	}()

	start := time.Now()
	err := safeCall(ctx, h, j)
	cancel()
	<-hbDone

	wctx, wcancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer wcancel()
	if err == nil {
		if ferr := q.finish(wctx, j); ferr != nil {
			log.Error("marking job done", "err", ferr)
			return
		}
		log.Info("job done", "duration", time.Since(start))
		return
	}

	var perm permanentError
	dead := errors.As(err, &perm) || j.Attempt >= j.MaxAttempts
	var retryAt time.Time
	if !dead {
		retryAt = store.Now().Add(q.backoff(j.Attempt))
	}
	if ferr := q.fail(wctx, j, err, dead, retryAt); ferr != nil {
		log.Error("recording job failure", "err", ferr, "job_err", err)
		return
	}
	if dead {
		log.Error("job dead", "err", err, "duration", time.Since(start))
	} else {
		log.Warn("job failed; will retry", "err", err, "retry_at", retryAt)
	}
}

func safeCall(ctx context.Context, h Handler, j Job) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("handler panicked: %v", r)
		}
	}()
	if h == nil {
		return Permanent(fmt.Errorf("no handler for kind %q", j.Kind))
	}
	return h(ctx, j)
}

// backoff returns BaseBackoff·2^(attempt-1), capped at MaxBackoff, with ±20% jitter.
func (q *Queue) backoff(attempt int) time.Duration {
	d := q.opts.BaseBackoff
	for i := 1; i < attempt && d < q.opts.MaxBackoff; i++ {
		d *= 2
	}
	d = min(d, q.opts.MaxBackoff)
	return time.Duration(float64(d) * (0.8 + 0.4*rand.Float64()))
}

func (q *Queue) renew(j Job) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := q.db.ExecContext(ctx,
		`UPDATE jobs SET locked_until = ? WHERE id = ? AND attempts = ? AND done_at IS NULL AND dead_at IS NULL`,
		store.Now().Add(q.opts.Lease), j.ID, j.Attempt)
	if err != nil {
		return true, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (q *Queue) finish(ctx context.Context, j Job) error {
	res, err := q.db.ExecContext(ctx,
		`UPDATE jobs SET done_at = ?, locked_until = NULL WHERE id = ? AND attempts = ? AND done_at IS NULL AND dead_at IS NULL`,
		store.Now(), j.ID, j.Attempt)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errors.New("lease lost before completion was recorded; the job may run again")
	}
	return nil
}

func (q *Queue) fail(ctx context.Context, j Job, jobErr error, dead bool, retryAt time.Time) error {
	msg := jobErr.Error()
	if len(msg) > maxErrorLen {
		msg = msg[:maxErrorLen]
	}
	var (
		res sql.Result
		err error
	)
	if dead {
		res, err = q.db.ExecContext(ctx,
			`UPDATE jobs SET dead_at = ?, locked_until = NULL, last_error = ? WHERE id = ? AND attempts = ? AND done_at IS NULL AND dead_at IS NULL`,
			store.Now(), msg, j.ID, j.Attempt)
	} else {
		res, err = q.db.ExecContext(ctx,
			`UPDATE jobs SET run_at = ?, locked_until = NULL, last_error = ? WHERE id = ? AND attempts = ? AND done_at IS NULL AND dead_at IS NULL`,
			retryAt, msg, j.ID, j.Attempt)
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errors.New("lease lost before the failure was recorded")
	}
	return nil
}

// Status is a job's stored state.
type Status struct {
	ID          string
	Kind        string
	Attempts    int
	MaxAttempts int
	RunAt       time.Time
	LockedUntil *time.Time
	LastError   string
	CreatedAt   time.Time
	DoneAt      *time.Time
	DeadAt      *time.Time
}

// Get returns a job's state, or store.ErrNotFound.
func Get(ctx context.Context, db store.Querier, id string) (Status, error) {
	var (
		s                  Status
		locked, done, dead sql.NullTime
		lastErr            sql.NullString
	)
	err := db.QueryRowContext(ctx, `SELECT id, kind, attempts, max_attempts, run_at, locked_until, last_error, created_at, done_at, dead_at
		FROM jobs WHERE id = ?`, id).Scan(&s.ID, &s.Kind, &s.Attempts, &s.MaxAttempts, &s.RunAt, &locked, &lastErr, &s.CreatedAt, &done, &dead)
	if errors.Is(err, sql.ErrNoRows) {
		return Status{}, fmt.Errorf("job %s: %w", id, store.ErrNotFound)
	}
	if err != nil {
		return Status{}, fmt.Errorf("reading job %s: %w", id, err)
	}
	s.LastError = lastErr.String
	s.LockedUntil = timePtr(locked)
	s.DoneAt = timePtr(done)
	s.DeadAt = timePtr(dead)
	return s, nil
}

func timePtr(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	v := t.Time
	return &v
}
