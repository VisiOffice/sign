package store_test

import (
	"context"
	"errors"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

func TestMigrationsMatchAcrossDialects(t *testing.T) {
	lite, err := store.Migrations(store.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	pg, err := store.Migrations(store.Postgres)
	if err != nil {
		t.Fatal(err)
	}
	if len(lite) == 0 || len(lite) != len(pg) {
		t.Fatalf("sqlite has %d migrations, postgres %d", len(lite), len(pg))
	}
	for i := range lite {
		if lite[i].Name != pg[i].Name {
			t.Errorf("migration %d: sqlite %s, postgres %s", i+1, lite[i].Name, pg[i].Name)
		}
	}
}

func TestMigrateIdempotent(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		again, err := db.Migrate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(again) != 0 {
			t.Fatalf("second Migrate applied %v", again)
		}
		v, err := db.SchemaVersion(ctx)
		if err != nil {
			t.Fatal(err)
		}
		all, _ := store.Migrations(db.Dialect())
		if v != len(all) {
			t.Fatalf("schema version %d, want %d", v, len(all))
		}
	})
}

func TestRefusesNewerSchema(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		if _, err := db.ExecContext(ctx, "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
			9999, "9999_future.sql", store.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Migrate(ctx); err == nil {
			t.Fatal("Migrate accepted a newer schema")
		}
	})
}

func TestSQLiteSettings(t *testing.T) {
	db := storetest.SQLite(t)
	ctx := context.Background()
	var mode string
	var fk, busy int
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busy); err != nil {
		t.Fatal(err)
	}
	if mode != "wal" || fk != 1 || busy < 1000 {
		t.Fatalf("journal_mode=%s foreign_keys=%d busy_timeout=%d", mode, fk, busy)
	}
}

func TestOpenErrorsHidePassword(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := store.Open(ctx, "postgres://u:sup3rsecret@127.0.0.1:1/db?connect_timeout=1")
	if err == nil {
		t.Skip("something is listening on port 1")
	}
	if regexp.MustCompile("sup3rsecret").MatchString(err.Error()) {
		t.Fatalf("error leaks password: %v", err)
	}
}

func TestOpenRejectsUnknownScheme(t *testing.T) {
	if _, err := store.Open(context.Background(), "mysql://x"); err == nil {
		t.Fatal("want error")
	}
	if _, err := store.Open(context.Background(), "sqlite://"+filepath.Join(t.TempDir(), "x.db?mode=ro")); err == nil {
		t.Fatal("want error for sqlite path with query")
	}
}

func TestSchemaConstraints(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		now := store.Now()
		uid := store.NewID()
		mustExec := func(q string, args ...any) {
			t.Helper()
			if _, err := db.ExecContext(ctx, q, args...); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
		mustFail := func(what, q string, args ...any) {
			t.Helper()
			if _, err := db.ExecContext(ctx, q, args...); err == nil {
				t.Fatalf("%s: accepted", what)
			}
		}
		mustExec("INSERT INTO users (id, display_name, email, email_verified, created_at) VALUES (?, ?, ?, ?, ?)",
			uid, "Ada", "ada@example.com", true, now)
		mustExec("INSERT INTO identities (user_id, issuer, subject, created_at) VALUES (?, ?, ?, ?)", uid, "https://id", "1", now)
		mustFail("duplicate identity", "INSERT INTO identities (user_id, issuer, subject, created_at) VALUES (?, ?, ?, ?)", uid, "https://id", "1", now)
		mustFail("identity for missing user", "INSERT INTO identities (user_id, issuer, subject, created_at) VALUES (?, ?, ?, ?)", "nope", "https://id", "2", now)

		oid := store.NewID()
		mustExec("INSERT INTO organizations (id, name, slug, created_at) VALUES (?, ?, ?, ?)", oid, "Acme", "acme", now)
		mustFail("duplicate slug", "INSERT INTO organizations (id, name, slug, created_at) VALUES (?, ?, ?, ?)", store.NewID(), "Acme 2", "acme", now)
		mustFail("bad role", "INSERT INTO memberships (org_id, user_id, role, created_at) VALUES (?, ?, ?, ?)", oid, uid, "god", now)
		mustExec("INSERT INTO memberships (org_id, user_id, role, created_at) VALUES (?, ?, ?, ?)", oid, uid, "owner", now)
		mustFail("duplicate membership", "INSERT INTO memberships (org_id, user_id, role, created_at) VALUES (?, ?, ?, ?)", oid, uid, "member", now)

		sid := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
		exp := now.Add(time.Hour)
		mustExec("INSERT INTO sessions (id, user_id, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?)", sid, uid, now, now, exp)
		mustFail("short session id", "INSERT INTO sessions (id, user_id, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?)", "abc", uid, now, now, exp)

		// Times round-trip exactly and compare in SQL.
		var gotExp time.Time
		var verified bool
		if err := db.QueryRowContext(ctx, "SELECT expires_at FROM sessions WHERE id = ? AND expires_at > ?", sid, now).Scan(&gotExp); err != nil {
			t.Fatal(err)
		}
		if !gotExp.Equal(exp) {
			t.Fatalf("expires_at = %v, want %v", gotExp, exp)
		}
		if err := db.QueryRowContext(ctx, "SELECT email_verified FROM users WHERE id = ?", uid).Scan(&verified); err != nil || !verified {
			t.Fatalf("email_verified = %v, %v", verified, err)
		}
	})
}

func TestTimeOrderingInSQL(t *testing.T) {
	// Times with and without fractional seconds must compare correctly as stored values.
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		offsets := []time.Duration{0, 500 * time.Millisecond, 250 * time.Millisecond, time.Second, 1, 999999 * time.Microsecond}
		for i, off := range offsets {
			if _, err := db.ExecContext(ctx,
				"INSERT INTO jobs (id, kind, payload, run_at, max_attempts, created_at) VALUES (?, 'k', '{}', ?, 1, ?)",
				store.NewID(), base.Add(off).Truncate(time.Microsecond), base); err != nil {
				t.Fatalf("insert %d: %v", i, err)
			}
		}
		// Non-UTC input is stored as UTC.
		local := base.Add(300 * time.Millisecond).In(time.FixedZone("X", -5*3600))
		var n int
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs WHERE run_at <= ?", local).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 3 { // 0, 250ms, and 1ns→truncated to 0
			t.Fatalf("run_at <= +300ms matched %d rows, want 3", n)
		}
	})
}

func TestInTxRollback(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		boom := errors.New("boom")
		err := db.InTx(ctx, func(tx *store.Tx) error {
			if _, err := tx.ExecContext(ctx, "INSERT INTO organizations (id, name, slug, created_at) VALUES (?, ?, ?, ?)",
				store.NewID(), "X", "x", store.Now()); err != nil {
				return err
			}
			return boom
		})
		if !errors.Is(err, boom) {
			t.Fatalf("err = %v", err)
		}
		var n int
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM organizations").Scan(&n); err != nil || n != 0 {
			t.Fatalf("count = %d, %v", n, err)
		}
	})
}

func TestBlobRegistry(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		r := store.BlobRegistry{DB: db}
		sum := "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
		if err := r.Record(ctx, "disk", "a/b", sum, 4, "text/plain"); err != nil {
			t.Fatal(err)
		}
		if err := r.Record(ctx, "disk", "a/b", sum, 4, "text/plain"); err == nil {
			t.Fatal("duplicate key accepted")
		}
		if locked, err := r.Locked(ctx, "a/b"); err != nil || locked {
			t.Fatalf("Locked = %v, %v", locked, err)
		}
		if err := r.MarkLocked(ctx, "a/b"); err != nil {
			t.Fatal(err)
		}
		if err := r.MarkLocked(ctx, "a/b"); err != nil {
			t.Fatalf("second MarkLocked: %v", err)
		}
		if locked, err := r.Locked(ctx, "a/b"); err != nil || !locked {
			t.Fatalf("Locked = %v, %v", locked, err)
		}
		if err := r.MarkLocked(ctx, "missing"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("MarkLocked(missing) = %v", err)
		}
		// The database itself refuses to change or delete a locked row.
		if _, err := db.ExecContext(ctx, "DELETE FROM blobs WHERE key = ?", "a/b"); err == nil {
			t.Fatal("database deleted a locked blob row")
		}
		if _, err := db.ExecContext(ctx, "UPDATE blobs SET sha256 = ? WHERE key = ?", sum[:63]+"0", "a/b"); err == nil {
			t.Fatal("database updated a locked blob row")
		}
		if _, err := db.ExecContext(ctx, "UPDATE blobs SET locked_at = NULL WHERE key = ?", "a/b"); err == nil {
			t.Fatal("database unlocked a blob row")
		}
		rec, err := r.Get(ctx, "a/b")
		if err != nil || rec.SHA256 != sum || rec.Size != 4 || rec.LockedAt == nil {
			t.Fatalf("Get = %+v, %v", rec, err)
		}
		_, err = r.Get(ctx, "nope")
		if !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("Get(nope) = %v", err)
		}
	})
}

func TestNewID(t *testing.T) {
	re := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	seen := map[string]bool{}
	prev := ""
	for range 1000 {
		id := store.NewID()
		if !re.MatchString(id) {
			t.Fatalf("bad UUIDv7 %q", id)
		}
		if seen[id] {
			t.Fatalf("duplicate %q", id)
		}
		seen[id] = true
		if id[:13] < prev[:min(13, len(prev))] {
			t.Fatalf("time prefix went backwards: %s after %s", id, prev)
		}
		prev = id
	}
}

func TestRebind(t *testing.T) {
	q := "SELECT * FROM t WHERE a = ? AND b = '?' AND c IN (?, ?)"
	if got := store.Rebind(store.SQLite, q); got != q {
		t.Fatalf("sqlite rebind changed query: %s", got)
	}
	want := "SELECT * FROM t WHERE a = $1 AND b = '?' AND c IN ($2, $3)"
	if got := store.Rebind(store.Postgres, q); got != want {
		t.Fatalf("postgres rebind = %s", got)
	}
}
