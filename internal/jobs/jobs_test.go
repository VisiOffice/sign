package jobs_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func fastOptions() jobs.Options {
	return jobs.Options{
		PollInterval: 10 * time.Millisecond,
		Lease:        2 * time.Second,
		BaseBackoff:  10 * time.Millisecond,
		MaxBackoff:   50 * time.Millisecond,
		Logger:       quiet,
	}
}

func start(t *testing.T, q *jobs.Queue) {
	t.Helper()
	if err := q.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = q.Stop(ctx)
	})
}

func waitStatus(t *testing.T, db *store.DB, id string, cond func(jobs.Status) bool) jobs.Status {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		s, err := jobs.Get(context.Background(), db, id)
		if err != nil {
			t.Fatal(err)
		}
		if cond(s) {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out; job state %+v", s)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func done(s jobs.Status) bool { return s.DoneAt != nil }
func dead(s jobs.Status) bool { return s.DeadAt != nil }

func TestSuccess(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		q := jobs.New(db, fastOptions())
		got := make(chan jobs.Job, 1)
		if err := q.Register("mail.send", func(ctx context.Context, j jobs.Job) error {
			got <- j
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		start(t, q)
		id, err := q.Enqueue(context.Background(), "mail.send", map[string]string{"to": "ada@example.com"}, jobs.EnqueueOptions{})
		if err != nil {
			t.Fatal(err)
		}
		s := waitStatus(t, db, id, done)
		j := <-got
		var p map[string]string
		if err := json.Unmarshal(j.Payload, &p); err != nil || p["to"] != "ada@example.com" {
			t.Fatalf("payload %s: %v", j.Payload, err)
		}
		if j.Attempt != 1 || s.Attempts != 1 || s.LockedUntil != nil || s.DeadAt != nil {
			t.Fatalf("job %+v status %+v", j, s)
		}
	})
}

func TestRetryThenSuccess(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		q := jobs.New(db, fastOptions())
		var calls atomic.Int32
		_ = q.Register("flaky", func(ctx context.Context, j jobs.Job) error {
			if calls.Add(1) < 3 {
				return errors.New("smtp: temporary failure")
			}
			return nil
		})
		start(t, q)
		id, err := q.Enqueue(context.Background(), "flaky", nil, jobs.EnqueueOptions{MaxAttempts: 5})
		if err != nil {
			t.Fatal(err)
		}
		s := waitStatus(t, db, id, done)
		if s.Attempts != 3 || calls.Load() != 3 {
			t.Fatalf("attempts %d calls %d, want 3", s.Attempts, calls.Load())
		}
		if s.LastError != "smtp: temporary failure" {
			t.Fatalf("last_error %q", s.LastError)
		}
	})
}

func TestDeadLetter(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		q := jobs.New(db, fastOptions())
		var calls, permCalls atomic.Int32
		_ = q.Register("broken", func(ctx context.Context, j jobs.Job) error {
			calls.Add(1)
			return errors.New("always fails")
		})
		_ = q.Register("invalid", func(ctx context.Context, j jobs.Job) error {
			permCalls.Add(1)
			return jobs.Permanent(errors.New("bad payload"))
		})
		_ = q.Register("panics", func(ctx context.Context, j jobs.Job) error {
			panic("boom")
		})
		start(t, q)
		ctx := context.Background()
		id, _ := q.Enqueue(ctx, "broken", nil, jobs.EnqueueOptions{MaxAttempts: 3})
		pid, _ := q.Enqueue(ctx, "invalid", nil, jobs.EnqueueOptions{MaxAttempts: 5})
		xid, _ := q.Enqueue(ctx, "panics", nil, jobs.EnqueueOptions{MaxAttempts: 1})

		s := waitStatus(t, db, id, dead)
		if s.Attempts != 3 || calls.Load() != 3 || s.DoneAt != nil || s.LastError != "always fails" {
			t.Fatalf("status %+v calls %d", s, calls.Load())
		}
		ps := waitStatus(t, db, pid, dead)
		if ps.Attempts != 1 || permCalls.Load() != 1 {
			t.Fatalf("permanent: status %+v calls %d", ps, permCalls.Load())
		}
		xs := waitStatus(t, db, xid, dead)
		if xs.LastError == "" {
			t.Fatalf("panic not recorded: %+v", xs)
		}
	})
}

// A worker that crashed mid-job leaves a claimed row with an old lease. Another worker must pick
// it up once the lease has run out; a crash during the final attempt marks the job dead.
func TestLeaseExpiryRecovery(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		past := store.Now().Add(-time.Minute)
		future := store.Now().Add(time.Hour)
		insert := func(attempts, maxAttempts int, lockedUntil time.Time) string {
			id := store.NewID()
			if _, err := db.ExecContext(ctx, `INSERT INTO jobs (id, kind, payload, run_at, attempts, max_attempts, locked_until, created_at)
				VALUES (?, 'work', '{}', ?, ?, ?, ?, ?)`, id, past, attempts, maxAttempts, lockedUntil, past); err != nil {
				t.Fatal(err)
			}
			return id
		}
		expired := insert(1, 5, past) // crashed on attempt 1: retry
		held := insert(1, 5, future)  // still leased by a live worker: leave alone
		lastTry := insert(3, 3, past) // crashed on the final attempt: dead

		var ran sync.Map
		q := jobs.New(db, fastOptions())
		_ = q.Register("work", func(ctx context.Context, j jobs.Job) error {
			ran.Store(j.ID, j.Attempt)
			return nil
		})
		start(t, q)

		s := waitStatus(t, db, expired, done)
		if a, _ := ran.Load(expired); a != 2 || s.Attempts != 2 {
			t.Fatalf("recovered job ran as attempt %v, status %+v", a, s)
		}
		ls := waitStatus(t, db, lastTry, dead)
		if ls.LastError == "" {
			t.Fatalf("lost final attempt: %+v", ls)
		}
		if _, ok := ran.Load(lastTry); ok {
			t.Fatal("job past max_attempts was run")
		}
		time.Sleep(50 * time.Millisecond)
		if _, ok := ran.Load(held); ok {
			t.Fatal("job with a live lease was run")
		}
	})
}

func TestLeaseRenewedWhileRunning(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		opts := fastOptions()
		opts.Lease = time.Second // renewed every third; generous so a busy CI database cannot miss it
		q := jobs.New(db, opts)
		var calls atomic.Int32
		_ = q.Register("slow", func(ctx context.Context, j jobs.Job) error {
			calls.Add(1)
			select {
			case <-time.After(3 * time.Second): // three leases long
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		start(t, q)
		id, _ := q.Enqueue(context.Background(), "slow", nil, jobs.EnqueueOptions{})
		s := waitStatus(t, db, id, done)
		if s.Attempts != 1 || calls.Load() != 1 {
			t.Fatalf("attempts %d calls %d: lease was not renewed", s.Attempts, calls.Load())
		}
	})
}

func TestGracefulStopDrains(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		q := jobs.New(db, fastOptions())
		started := make(chan struct{})
		release := make(chan struct{})
		_ = q.Register("long", func(ctx context.Context, j jobs.Job) error {
			close(started)
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		if err := q.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		id, _ := q.Enqueue(context.Background(), "long", nil, jobs.EnqueueOptions{})
		<-started

		stopped := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			stopped <- q.Stop(ctx)
		}()
		select {
		case err := <-stopped:
			t.Fatalf("Stop returned before the running job finished: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
		close(release)
		if err := <-stopped; err != nil {
			t.Fatalf("Stop = %v", err)
		}
		if s, _ := jobs.Get(context.Background(), db, id); s.DoneAt == nil {
			t.Fatalf("drained job not done: %+v", s)
		}
		// No new jobs are taken after Stop.
		id2, _ := jobs.Enqueue(context.Background(), db, "long", nil, jobs.EnqueueOptions{})
		time.Sleep(50 * time.Millisecond)
		if s, _ := jobs.Get(context.Background(), db, id2); s.Attempts != 0 {
			t.Fatalf("job claimed after Stop: %+v", s)
		}
	})
}

func TestStopDeadlineCancelsHandlers(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		q := jobs.New(db, fastOptions())
		started := make(chan struct{})
		_ = q.Register("stuck", func(ctx context.Context, j jobs.Job) error {
			close(started)
			<-ctx.Done()
			return ctx.Err()
		})
		_ = q.Start(context.Background())
		id, _ := q.Enqueue(context.Background(), "stuck", nil, jobs.EnqueueOptions{})
		<-started
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		if err := q.Stop(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Stop = %v, want deadline exceeded", err)
		}
		s, _ := jobs.Get(context.Background(), db, id)
		if s.DoneAt != nil || s.DeadAt != nil || s.LastError == "" {
			t.Fatalf("cancelled job should be scheduled for retry: %+v", s)
		}
	})
}

func TestEnqueueTxRollback(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		var id string
		_ = db.InTx(ctx, func(tx *store.Tx) error {
			var err error
			id, err = jobs.Enqueue(ctx, tx, "mail.send", json.RawMessage(`{"a":1}`), jobs.EnqueueOptions{})
			if err != nil {
				t.Fatal(err)
			}
			return errors.New("roll back")
		})
		if _, err := jobs.Get(ctx, db, id); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("job survived rollback: %v", err)
		}
	})
}

func TestFutureRunAtWaits(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		q := jobs.New(db, fastOptions())
		var calls atomic.Int32
		_ = q.Register("later", func(ctx context.Context, j jobs.Job) error { calls.Add(1); return nil })
		start(t, q)
		runAt := time.Now().Add(time.Second)
		id, _ := q.Enqueue(context.Background(), "later", nil, jobs.EnqueueOptions{RunAt: runAt})
		time.Sleep(200 * time.Millisecond)
		// Only meaningful while run_at is still ahead: a loaded machine can be slower than that.
		if ran, now := calls.Load(), time.Now(); ran != 0 && now.Before(runAt) {
			t.Fatal("job ran before run_at")
		}
		waitStatus(t, db, id, done)
	})
}

func TestUnregisteredKindsAreLeftAlone(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		q := jobs.New(db, fastOptions())
		_ = q.Register("known", func(ctx context.Context, j jobs.Job) error { return nil })
		start(t, q)
		other, _ := q.Enqueue(context.Background(), "from.newer.version", nil, jobs.EnqueueOptions{})
		known, _ := q.Enqueue(context.Background(), "known", nil, jobs.EnqueueOptions{})
		waitStatus(t, db, known, done)
		if s, _ := jobs.Get(context.Background(), db, other); s.Attempts != 0 {
			t.Fatalf("unregistered kind was claimed: %+v", s)
		}
	})
}

func TestRegisterErrors(t *testing.T) {
	q := jobs.New(storetest.SQLite(t), fastOptions())
	h := func(context.Context, jobs.Job) error { return nil }
	if err := q.Register("a", h); err != nil {
		t.Fatal(err)
	}
	if err := q.Register("a", h); err == nil {
		t.Fatal("duplicate Register accepted")
	}
	start(t, q)
	if err := q.Register("b", h); err == nil {
		t.Fatal("Register after Start accepted")
	}
}

// On Postgres, many workers share the table; each job must run exactly once.
func TestPostgresManyWorkersRunEachJobOnce(t *testing.T) {
	db := storetest.Postgres(t)
	ctx := context.Background()
	var mu sync.Mutex
	counts := map[string]int{}
	h := func(ctx context.Context, j jobs.Job) error {
		mu.Lock()
		counts[j.ID]++
		mu.Unlock()
		time.Sleep(time.Millisecond)
		return nil
	}
	// Two queues stand in for two instances, four workers each.
	var ids []string
	for range 2 {
		opts := fastOptions()
		opts.Workers = 4
		q := jobs.New(db, opts)
		_ = q.Register("fanout", h)
		start(t, q)
	}
	for range 100 {
		id, err := jobs.Enqueue(ctx, db, "fanout", nil, jobs.EnqueueOptions{})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	for _, id := range ids {
		waitStatus(t, db, id, done)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, id := range ids {
		if counts[id] != 1 {
			t.Fatalf("job %s ran %d times", id, counts[id])
		}
	}
}
