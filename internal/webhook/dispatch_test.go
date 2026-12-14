package webhook

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

type received struct {
	sync.Mutex
	headers []http.Header
	bodies  [][]byte
	status  int
}

func (r *received) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	b, _ := io.ReadAll(req.Body)
	r.Lock()
	defer r.Unlock()
	r.headers = append(r.headers, req.Header.Clone())
	r.bodies = append(r.bodies, b)
	if r.status != 0 {
		w.WriteHeader(r.status)
	}
}

func (r *received) count() int {
	r.Lock()
	defer r.Unlock()
	return len(r.bodies)
}

func dispatchFixture(t *testing.T, db *store.DB, hook http.Handler) (*Service, string, *[]string) {
	t.Helper()
	ctx := t.Context()
	now := store.Now()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{"INSERT INTO organizations (id,name,slug,created_at) VALUES ('org','Org','org',?),('other','Other','other',?)", []any{now, now}},
		{"INSERT INTO documents (id,org_id,title,source_kind,created_by,created_at) VALUES ('doc','org','Doc','pdf','sender',?)", []any{now}},
		{"INSERT INTO document_versions (id,document_id,blob_key,sha256,page_count,page_sizes,created_at) VALUES ('v','doc','key',?,1,'[]',?)", []any{audit.GenesisHash("d").String(), now}},
		{"INSERT INTO envelopes (id,org_id,document_id,document_version_id,created_by,title,created_at,updated_at) VALUES ('env','org','doc','v','sender','Doc',?,?)", []any{now, now}},
	} {
		if _, err := db.ExecContext(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	client, _, base := testServer(t, hook, true, Options{})
	var rendered []string
	s := New(db, client, func(_ context.Context, org, id string) (json.RawMessage, error) {
		rendered = append(rendered, org+"/"+id)
		if org != "org" {
			return nil, store.ErrNotFound
		}
		return json.RawMessage(`{"id":"sr_` + id + `","title":"Doc"}`), nil
	})
	return s, base, &rendered
}

func appendEvent(t *testing.T, db *store.DB, action audit.Action) audit.Event {
	t.Helper()
	ev, err := audit.Append(t.Context(), audit.NewSQLStore(db), "env", audit.Event{Action: action, Actor: audit.Actor{Kind: audit.ActorSigner, ID: "s1"}})
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

// deliverAll runs every queued delivery attempt directly, as the queue would.
func deliverAll(t *testing.T, s *Service) int {
	t.Helper()
	ctx := t.Context()
	rows, err := s.db.QueryContext(ctx, "SELECT id,payload FROM jobs WHERE kind=? AND done_at IS NULL AND dead_at IS NULL ORDER BY id", jobDeliver)
	if err != nil {
		t.Fatal(err)
	}
	var list []jobs.Job
	for rows.Next() {
		var j jobs.Job
		var payload string
		if err := rows.Scan(&j.ID, &payload); err != nil {
			t.Fatal(err)
		}
		j.Payload = []byte(payload)
		list = append(list, j)
	}
	rows.Close()
	for _, j := range list {
		if err := s.deliver(ctx, j); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.ExecContext(ctx, "UPDATE jobs SET done_at=? WHERE id=?", store.Now(), j.ID); err != nil {
			t.Fatal(err)
		}
	}
	return len(list)
}

func TestDispatchDeliversSignedEvents(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := t.Context()
		hook := &received{}
		s, base, rendered := dispatchFixture(t, db, hook)

		// An event before any endpoint exists is never delivered.
		appendEvent(t, db, audit.ActionEnvelopeSent)
		sub, secret, err := s.Create(ctx, "org", base+"/hook", []EventType{EventViewed, EventCompleted})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.Create(ctx, "org", base+"/hook", []EventType{"bogus"}); !errors.Is(err, ErrSubscription) {
			t.Fatalf("unknown event accepted: %v", err)
		}
		if strings.Contains(mustJSON(t, sub), secret) {
			t.Fatal("subscription JSON carries the secret")
		}
		time.Sleep(2 * time.Millisecond)
		viewed := appendEvent(t, db, audit.ActionSignerViewed)
		appendEvent(t, db, audit.ActionSignerSigned) // not subscribed

		if _, err := s.collect(ctx); err != nil {
			t.Fatal(err)
		}
		if n := deliverAll(t, s); n != 1 {
			t.Fatalf("%d deliveries, want 1 (viewed)", n)
		}
		// A second pass finds nothing new.
		if _, err := s.collect(ctx); err != nil {
			t.Fatal(err)
		}
		if n := deliverAll(t, s); n != 0 {
			t.Fatalf("%d deliveries on an idle pass", n)
		}
		if hook.count() != 1 {
			t.Fatalf("%d requests", hook.count())
		}
		h, body := hook.headers[0], hook.bodies[0]
		if err := Verify(secret, h.Get(HeaderSignature), body, 5*time.Minute); err != nil {
			t.Fatalf("signature does not verify: %v", err)
		}
		if Verify("whsec_wrong", h.Get(HeaderSignature), body, 5*time.Minute) == nil {
			t.Fatal("signature verifies with another secret")
		}
		var payload struct {
			Event struct {
				ID, Type, Timestamp string
			}
			SignatureRequest struct{ ID string } `json:"signature_request"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatal(err)
		}
		if payload.Event.Type != "signature_request.viewed" || payload.Event.ID != "evt_"+viewed.ID ||
			payload.Event.Timestamp == "" || payload.SignatureRequest.ID != "sr_env" {
			t.Fatalf("payload %s", body)
		}
		if h.Get("User-Agent") != UserAgent || h.Get(HeaderEvent) != "signature_request.viewed" || h.Get(HeaderDelivery) == "" {
			t.Fatalf("headers %v", h)
		}

		// finalize's completion outbox row is delivered once, then consumed.
		if _, err := db.ExecContext(ctx, "INSERT INTO webhook_events (id,org_id,envelope_id,event_type,payload,created_at) VALUES ('evt_done','org','env',?,'{}',?)", EventCompleted, store.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := s.collect(ctx); err != nil {
			t.Fatal(err)
		}
		if n := deliverAll(t, s); n != 1 {
			t.Fatalf("%d completion deliveries", n)
		}
		var left int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM webhook_events").Scan(&left); err != nil || left != 0 {
			t.Fatalf("completion row not consumed: %d %v", left, err)
		}
		if got := hook.headers[1].Get(HeaderEvent); got != "signature_request.completed" {
			t.Fatalf("second delivery %s", got)
		}
		if len(*rendered) != 2 {
			t.Fatalf("rendered %v", *rendered)
		}

		// Another organisation's endpoint never sees this envelope.
		if _, _, err := s.Create(ctx, "other", base+"/other", nil); err != nil {
			t.Fatal(err)
		}
		appendEvent(t, db, audit.ActionSignerViewed)
		if _, err := s.collect(ctx); err != nil {
			t.Fatal(err)
		}
		deliverAll(t, s)
		if hook.count() != 3 {
			t.Fatalf("%d requests after a third event", hook.count())
		}
		var other int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM webhook_deliveries d JOIN webhook_endpoints e ON e.id=d.endpoint_id WHERE e.org_id='other'").Scan(&other); err != nil || other != 0 {
			t.Fatalf("other org got %d deliveries (%v)", other, err)
		}
	})
}

func TestDispatchRetriesAndDisables(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := t.Context()
		hook := &received{status: 500}
		s, base, _ := dispatchFixture(t, db, hook)
		s.policy = DisablePolicy{MaxConsecutiveFailures: 2}
		sub, _, err := s.Create(ctx, "org", base+"/hook", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Test(ctx, "org", sub.ID); err != nil {
			t.Fatal(err)
		}
		deliverAll(t, s)
		got, err := s.Get(ctx, "org", sub.ID)
		if err != nil || !got.Enabled || got.Failures != 1 {
			t.Fatalf("after one failure: %+v %v", got, err)
		}
		// The retry is scheduled with the same delivery id.
		var attempts int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM jobs WHERE kind=? AND done_at IS NULL", jobDeliver).Scan(&attempts); err != nil || attempts != 1 {
			t.Fatalf("retry jobs %d %v", attempts, err)
		}
		deliverAll(t, s)
		if hook.headers[0].Get(HeaderDelivery) != hook.headers[1].Get(HeaderDelivery) {
			t.Fatal("a retry changed the delivery id")
		}
		got, err = s.Get(ctx, "org", sub.ID)
		if err != nil || got.Enabled {
			t.Fatalf("endpoint still enabled after the policy's failures: %+v %v", got, err)
		}
		if _, err := s.Test(ctx, "org", sub.ID); !errors.Is(err, ErrDisabled) {
			t.Fatalf("test on a disabled endpoint: %v", err)
		}
		on := true
		got, err = s.Update(ctx, "org", sub.ID, Changes{Enabled: &on})
		if err != nil || !got.Enabled || got.Failures != 0 {
			t.Fatalf("re-enabled: %+v %v", got, err)
		}
		if _, err := s.Get(ctx, "other", sub.ID); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("another org reads the endpoint: %v", err)
		}
		if err := s.Delete(ctx, "other", sub.ID); err == nil {
			t.Fatal("another org deleted the endpoint")
		}
		if err := s.Delete(ctx, "org", sub.ID); err != nil {
			t.Fatal(err)
		}
	})
}

func TestStartSchedulesOneDispatcher(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := t.Context()
		s := New(db, nil, nil)
		for range 3 {
			if err := s.Start(ctx); err != nil {
				t.Fatal(err)
			}
		}
		var n int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM jobs WHERE kind=?", jobDispatch).Scan(&n); err != nil || n != 1 {
			t.Fatalf("%d dispatcher jobs (%v)", n, err)
		}
	})
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
