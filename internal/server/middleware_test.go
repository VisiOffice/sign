package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

func TestRecoverPanics(t *testing.T) {
	logs := &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(logs, nil))
	h := requestID(recoverPanics(logger, securityHeaders(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom with secret-in-panic")
	}))))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/x", nil))
	if rec.Code != 500 {
		t.Fatalf("status %d", rec.Code)
	}
	var e struct{ Error struct{ Code string } }
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e.Error.Code != "internal_error" {
		t.Fatalf("body %s", rec.Body)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("500 after a panic lacks security headers")
	}
	if strings.Contains(logs.String(), "secret-in-panic") || !strings.Contains(logs.String(), "handler panic") {
		t.Fatalf("logs: %s", logs)
	}
}

func TestRecoverPanicsAfterWrite(t *testing.T) {
	h := recoverPanics(slog.New(slog.DiscardHandler), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		panic("late")
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != http.StatusAccepted || rec.Body.Len() != 0 {
		t.Fatalf("a late panic changed the response: %d %q", rec.Code, rec.Body)
	}
}

func TestSecurityHeadersForceNoReferrer(t *testing.T) {
	h := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Referrer-Policy", "unsafe-url") // a handler that sets its own
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		_, _ = io.WriteString(w, "ok")
	}))
	for path, want := range map[string]string{
		"/sign/abc":        "no-referrer",
		"/sign":            "no-referrer",
		"/api/sign/x":      "no-referrer",
		"/auth/link":       "no-referrer",
		"/api/auth/me":     "no-referrer",
		"/setup":           "no-referrer",
		"/signin":          "unsafe-url",
		"/documents/sr_x":  "unsafe-url",
		"/api/envelopes/x": "unsafe-url",
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if got := rec.Header().Get("Referrer-Policy"); got != want {
			t.Errorf("%s: Referrer-Policy %q, want %q", path, got, want)
		}
		if rec.Header().Get("Content-Security-Policy") != "default-src 'self'" {
			t.Errorf("%s: handler's CSP was overridden", path)
		}
	}
}

func TestLimitBodies(t *testing.T) {
	h := limitBodies(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			httpx.Error(w, http.StatusRequestEntityTooLarge, "too_large", "too large")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	tests := []struct {
		method, path string
		size         int
		chunked      bool
		want         int
	}{
		{"POST", "/api/envelopes/sr_x/send", defaultBodyLimit, false, 204},
		{"POST", "/api/envelopes/sr_x/send", defaultBodyLimit + 1, false, 413},
		{"POST", "/api/envelopes/sr_x/send", defaultBodyLimit + 1, true, 413},
		{"POST", "/api/documents", defaultBodyLimit + 1, false, 204},
		{"POST", "/api/documents", uploadBodyLimit + 1, true, 413},
	}
	for _, tt := range tests {
		req := httptest.NewRequest(tt.method, tt.path, strings.NewReader(strings.Repeat("x", tt.size)))
		if tt.chunked {
			req.ContentLength = -1
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tt.want {
			t.Errorf("%s %s %d bytes (chunked %v) = %d, want %d", tt.method, tt.path, tt.size, tt.chunked, rec.Code, tt.want)
		}
	}
}

func TestClientIPMiddleware(t *testing.T) {
	proxies, err := httpx.ParseTrustedProxies([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	var gotIP, gotRemote string
	h := resolveClientIP(proxies, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		gotIP, gotRemote = httpx.ClientIP(r), r.RemoteAddr
	}))
	for _, tt := range []struct{ remote, xff, ip string }{
		{"10.1.2.3:5000", "203.0.113.9", "203.0.113.9"},
		{"192.0.2.1:5000", "203.0.113.9", "192.0.2.1"}, // not a trusted proxy: header ignored
		{"10.1.2.3:5000", "", "10.1.2.3"},
	} {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = tt.remote
		if tt.xff != "" {
			req.Header.Set("X-Forwarded-For", tt.xff)
		}
		h.ServeHTTP(httptest.NewRecorder(), req)
		if gotIP != tt.ip || !strings.HasPrefix(gotRemote, tt.ip+":") {
			t.Errorf("remote %s xff %q: ClientIP %q RemoteAddr %q, want %s", tt.remote, tt.xff, gotIP, gotRemote, tt.ip)
		}
	}
}

func TestSchedulePurge(t *testing.T) {
	storetest.Each(t, testSchedulePurge)
}

func testSchedulePurge(t *testing.T, db *store.DB) {
	ctx := context.Background()
	count := func() int {
		var n int
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs WHERE kind = ? AND done_at IS NULL", mail.JobKindPurge).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if err := SchedulePurge(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := SchedulePurge(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 1 {
		t.Fatalf("%d pending purge jobs after scheduling twice, want 1", n)
	}
	// The running job re-schedules itself: it does not count as pending.
	var id string
	if err := db.QueryRowContext(ctx, "SELECT id FROM jobs WHERE kind = ?", mail.JobKindPurge).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err := schedulePurge(ctx, db, time.Now().Add(purgeEvery), id); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 2 {
		t.Fatalf("%d pending purge jobs after re-scheduling, want 2", n)
	}
}

func TestScheduledChallengeCleanup(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := t.Context()
		now := store.Now()
		for i, expires := range []time.Time{now.Add(-time.Minute), now.Add(time.Hour)} {
			id := strings.Repeat(string(rune('a'+i)), 64)
			if _, err := db.ExecContext(ctx, "INSERT INTO webauthn_challenges (id,kind,data,created_at,expires_at) VALUES (?,'login','{}',?,?)", id, now, expires); err != nil {
				t.Fatal(err)
			}
		}
		q := jobs.New(db, jobs.Options{PollInterval: 10 * time.Millisecond})
		if err := RegisterMail(q, db, mail.NewOutbox(db, mail.NewMemoryTransport(), mail.OutboxOptions{})); err != nil {
			t.Fatal(err)
		}
		if err := SchedulePurge(ctx, db, now); err != nil {
			t.Fatal(err)
		}
		if err := q.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer q.Stop(ctx)
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			var n int
			if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs WHERE kind=? AND done_at IS NOT NULL", mail.JobKindPurge).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n > 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		var total, live int
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*), COUNT(CASE WHEN expires_at > ? THEN 1 END) FROM webauthn_challenges", now).Scan(&total, &live); err != nil || total != 1 || live != 1 {
			t.Fatalf("remaining challenges %d, live %d, err %v", total, live, err)
		}
	})
}
