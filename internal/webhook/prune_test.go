package webhook

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

func TestPruneHistoryAndDownloads(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := t.Context()
		s, base, _ := dispatchFixture(t, db, &received{})
		sub, _, err := s.Create(ctx, "org", base+"/hook", nil)
		if err != nil {
			t.Fatal(err)
		}
		now := store.Now()
		retention := 48 * time.Hour
		cutoff := now.Add(-retention)
		old := cutoff.Add(-time.Hour)
		exec := func(q string, args ...any) {
			t.Helper()
			if _, err := db.ExecContext(ctx, q, args...); err != nil {
				t.Fatal(err)
			}
		}
		count := func(want int, q string, args ...any) {
			t.Helper()
			var n int
			if err := db.QueryRowContext(ctx, q, args...).Scan(&n); err != nil || n != want {
				t.Fatalf("%s: got %d, want %d: %v", q, n, want, err)
			}
		}
		for _, tc := range []struct {
			key            string
			event, attempt time.Time
			finished       bool
		}{
			{"prunable", old, old, true},
			{"pending", old, old, false},
			{"recent_attempt", old, now, true},
			{"at_cutoff", cutoff, cutoff, true},
		} {
			exec(`INSERT INTO webhook_deliveries(delivery_key,event_id,endpoint_id,event_type,occurred_at,request_json,attempts,finished)
				VALUES(?,?,?,'test',?,'{}',1,?)`, tc.key, tc.key, sub.ID, tc.event, tc.finished)
			exec(`INSERT INTO webhook_attempts(delivery_id,attempt,started_at)
				SELECT id,1,? FROM webhook_deliveries WHERE delivery_key=?`, tc.attempt, tc.key)
		}
		for id, expiry := range map[string]time.Time{"expired": old, "just_expired": now, "active": now.Add(time.Hour)} {
			exec("INSERT INTO completion_downloads(id,envelope_id,email,expires_at) VALUES(?,'env','signer@example.test',?)", id, expiry)
		}
		// Separate processes may register and seed against the same store.
		for range 2 {
			if err := s.RegisterPruning(ctx, jobs.New(db, jobs.Options{}), retention); err != nil {
				t.Fatal(err)
			}
		}
		var first string
		if err := db.QueryRowContext(ctx, "SELECT prune_job_id FROM webhook_schedule").Scan(&first); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := s.schedulePrune(ctx, first, now, retention); err != nil {
				t.Fatal(err)
			}
		}
		count(2, "SELECT COUNT(*) FROM jobs WHERE kind=?", pruneKind)
		count(1, "SELECT COUNT(*) FROM jobs WHERE kind=? AND run_at=?", pruneKind, now.Add(24*time.Hour))
		count(0, "SELECT COUNT(*) FROM webhook_deliveries WHERE delivery_key='prunable'")
		count(3, "SELECT COUNT(*) FROM webhook_deliveries")
		count(3, "SELECT COUNT(*) FROM webhook_attempts")
		count(1, "SELECT COUNT(*) FROM completion_downloads")
		count(1, "SELECT COUNT(*) FROM completion_downloads WHERE id='active'")
	})
}

func TestRetentionSetting(t *testing.T) {
	if config.Default().Webhooks.Retention != 30*24*time.Hour {
		t.Fatal("expected thirty days of webhook history by default")
	}
	path := filepath.Join(t.TempDir(), "visisign.toml")
	if err := os.WriteFile(path, []byte("[webhooks]\nretention = \"48h\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := config.Load(path, true, nil)
	if err != nil || cfg.Webhooks.Retention != 48*time.Hour || cfg.Validate() != nil {
		t.Fatal("could not load the configured retention", err)
	}
	cfg.Webhooks.Retention = 0
	if cfg.Validate() == nil {
		t.Fatal("accepted zero retention")
	}
}
