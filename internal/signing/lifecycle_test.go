package signing

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

func TestAccessCodeAndOrigin(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		f.send(`{"access_code":"correct"}`)
		raw := f.copy("one")
		f.open(raw, true)
		v := readView(t, f.call("GET", "/api/sign/session", "", 200))
		if !v.RequiresCode || v.AccessVerified || v.Pages != 0 || len(v.Fields) > 0 {
			t.Fatal("document visible before access verification")
		}
		f.call("GET", "/api/sign/document", "", 403)
		f.post("/api/sign/consent", `{"accepted":true}`, 403)
		for _, tc := range []struct {
			origin, site string
			status       int
		}{{"", "", 403}, {"https://other.example.test", "same-site", 403}, {"https://other.example.test", "same-origin", 403}, {"", "same-origin", 200}} {
			req := httptest.NewRequest("POST", "/api/sign/verify-access-code", strings.NewReader(`{"code":"correct"}`))
			req.Header.Set("X-Envelope-ID", v.EnvelopeID)
			req.Header.Set("X-Signer-ID", v.Signer.ID)
			req.Header.Set("Origin", tc.origin)
			req.Header.Set("Sec-Fetch-Site", tc.site)
			req.AddCookie(f.cookie)
			w := httptest.NewRecorder()
			f.mux.ServeHTTP(w, req)
			if w.Code != tc.status {
				t.Fatalf("CSRF check returned %d, want %d", w.Code, tc.status)
			}
		}
		f.open(raw, true)
		for i := 1; i <= 5; i++ {
			want := 403
			if i == 5 {
				want = 429
			}
			f.post("/api/sign/verify-access-code", `{"code":"incorrect"}`, want)
			f.open(raw, true)
		}
		f.post("/api/sign/verify-access-code", `{"code":"correct"}`, 429)
		replacement := f.copy("one")
		f.open(raw, false)
		f.open(replacement, true)
		f.post("/api/sign/verify-access-code", `{"code":"correct"}`, 200)
		f.call("GET", "/api/sign/document", "", 200)
		events, err := audit.NewSQLStore(db).List(t.Context(), "env")
		if err != nil {
			t.Fatal(err)
		}
		failures := 0
		for _, e := range events {
			if e.Action == audit.ActionSignerVerified && e.Metadata["success"] == false {
				failures++
			}
		}
		if failures != 5 {
			t.Fatalf("recorded %d failed attempts", failures)
		}
	})
}

func TestEmailCode(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		f.call("PATCH", envPath+"/signing-settings", `{"email_code_required":true}`, 200)
		f.send("{}")
		f.call("PATCH", envPath+"/signing-settings", `{"email_code_required":false}`, 409)
		raw := f.copy("one")
		f.open(raw, true)
		v := readView(t, f.call("GET", "/api/sign/session", "", 200))
		if !v.RequiresEmail || v.EmailVerified || len(v.Fields) > 0 {
			t.Fatal("email challenge bypassed")
		}
		path := "/api/sign/email-code"
		newCode := func() string {
			t.Helper()
			w := f.post(path, "{}", 200)
			ms := f.memory.Sent()
			m := ms[len(ms)-1]
			match := regexp.MustCompile(`\b[0-9]{6}\b`).FindString(m.Text)
			if m.To.Email != "one@example.test" || match == "" || strings.Contains(w.Body.String(), match) || strings.Contains(f.logs.String(), match) {
				t.Fatal("email challenge delivery")
			}
			return `{"code":"` + match + `"}`
		}
		expired := newCode()
		f.post(path, "{}", 429)
		f.now = f.now.Add(10 * time.Minute)
		f.post(path, expired, 403)
		valid := newCode()
		original := f.cookie
		f.open(raw, true)
		f.post(path, valid, 403)
		f.cookie = original
		f.post(path, valid, 200)
		f.post(path, valid, 400)
		f.call("GET", "/api/sign/document", "", 200)
		f.open(raw, true)
		for i := 0; i < 3; i++ {
			w := 403
			if i == 2 {
				w = 429
			}
			f.post(path, `{"code":"invalid"}`, w)
		}
		f.post(path, "{}", 429)
	})
}

func TestDeclineAndVoid(t *testing.T) {
	for _, status := range []string{"declined", "voided"} {
		t.Run(status, func(t *testing.T) {
			storetest.Each(t, func(t *testing.T, db *store.DB) {
				f := setup(t, db)
				f.send("{}")
				f.job("envelope.notify_signers", "")
				raw := f.deliver(mail.KindSigningRequest, "one")
				f.open(raw, true)
				switch status {
				case "declined":
					v := readView(t, f.post("/api/sign/decline", `{"reason":"Needs revision"}`, 200))
					if v.Status != status || v.Reason == nil || v.Declined == nil {
						t.Fatal("missing decline snapshot")
					}
					f.count(1, "SELECT count(*) FROM mail_outbox WHERE kind=? AND to_addr='sender@example.test'", mail.KindDeclined)
				case "voided":
					f.post(envPath+"/void", `{"reason":"Cancelled"}`, 200)
					f.job("envelope.voided", "")
					f.job("envelope.voided", "")
					f.count(1, "SELECT count(*) FROM mail_outbox WHERE kind=?", mail.KindVoided)
					f.count(0, "SELECT count(*) FROM mail_outbox WHERE kind=? AND to_addr='two@example.test'", mail.KindVoided)
				}
				f.count(1, "SELECT count(*) FROM envelopes WHERE status=?", status)
				f.count(0, "SELECT count(*) FROM signer_links")
				f.count(0, "SELECT count(*) FROM signer_sessions")
				f.open(raw, false)
				f.call("GET", "/api/sign/session", "", 401)
			})
		})
	}
}

func TestRotationAndWrongTurn(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		f.send("{}")
		f.job("envelope.notify_signers", "")
		f.org = "other"
		f.post(envPath+"/remind", "{}", 404)
		f.post(envPath+"/signers/sig_one/link", "", 404)
		f.org = ""
		f.post(envPath+"/signers/sig_one/link", "", 401)
		f.org = "org"
		raw := f.copy("one")
		f.open(raw, true)
		f.accept()
		v := readView(t, f.call("GET", "/api/sign/session", "", 200))
		// An earlier authorized HTTP request cannot commit MarkSigned after rotation.
		f.post(envPath+"/remind", `{"signer_id":"sig_one"}`, 200)
		if err := f.s.envelopes.MarkSigned(t.Context(), "env", "one", v.Consent, envelope.Submission{ID: "field-one", Value: "Old session"}); err == nil {
			t.Fatal("revoked signature authorization committed")
		}
		f.call("GET", "/api/sign/session", "", 401)
		f.open(raw, false)
		raw = f.deliver(mail.KindReminder, "one")
		f.open(raw, true)
		// Even a stale row marked waiting cannot skip an earlier unsigned turn.
		f.exec("UPDATE signers SET order_index=0,status='waiting' WHERE id='two'")
		f.open(raw, false)
		f.call("GET", "/api/sign/document", "", 409)
		f.post("/api/sign/decline", `{"reason":"No"}`, 409)
		f.exec("UPDATE signers SET order_index=2,status='pending' WHERE id='two'")
		// The delayed initial mail delivery cannot undo the reminder or mint another link.
		var id string
		if err := db.QueryRowContext(t.Context(), "SELECT id FROM mail_outbox WHERE kind=?", mail.KindSigningRequest).Scan(&id); err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(map[string]string{"outbox_id": id})
		n := f.memory.Count()
		if err := f.outbox.HandleSend(t.Context(), jobs.Job{Payload: data}); err != nil {
			t.Fatal(err)
		}
		if f.memory.Count() != n {
			t.Fatal("delivered superseded invitation")
		}
		f.open(raw, true)
	})
}

func TestTickIdleExpiryAndReminders(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		f.exec("UPDATE envelopes SET reminder_interval_days=1,reminder_max=1 WHERE id='env'")
		f.send(`{"expires_in_days":30}`)
		f.job("envelope.notify_signers", "")
		raw := f.deliver(mail.KindSigningRequest, "one")
		f.open(raw, true)
		if delta := f.cookie.Expires.Sub(f.now); delta > 14*24*time.Hour || delta < 14*24*time.Hour-time.Second {
			t.Fatal("wrong default link lifetime")
		}
		start := f.now
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				if err := f.s.Start(t.Context()); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		f.count(1, "SELECT count(*) FROM jobs WHERE kind='signing.tick'")
		tick := func() {
			t.Helper()
			var id string
			if err := db.QueryRowContext(t.Context(), "SELECT job_id FROM signing_schedule").Scan(&id); err != nil {
				t.Fatal(err)
			}
			j := jobs.Job{ID: id, Kind: "signing.tick"}
			for range 2 {
				if err := f.s.tick(t.Context(), j); err != nil {
					t.Fatal(err)
				}
			}
			f.exec("UPDATE jobs SET done_at=? WHERE id=?", f.now, id)
			f.count(1, "SELECT count(*) FROM jobs WHERE kind='signing.tick' AND done_at IS NULL AND run_at=?", f.now.Add(time.Hour))
		}
		f.now = f.now.Add(119 * time.Minute)
		f.call("GET", "/api/sign/session", "", 200)
		f.now = f.now.Add(2 * time.Hour)
		f.call("GET", "/api/sign/session", "", 401)
		f.open(raw, true)
		tick()
		f.count(0, "SELECT count(*) FROM mail_outbox WHERE kind=?", mail.KindReminder)
		f.now = start.Add(24 * time.Hour)
		tick()
		f.open(raw, false)
		raw = f.deliver(mail.KindReminder, "one")
		f.open(raw, true)
		f.now = f.now.Add(24 * time.Hour)
		tick()
		f.count(1, "SELECT count(*) FROM mail_outbox WHERE kind=?", mail.KindReminder)
		f.now = start.Add(15 * 24 * time.Hour)
		f.open(raw, false)
		// A fresh link near expiry is clamped to the envelope deadline.
		f.now = start.Add(29 * 24 * time.Hour)
		raw = f.copy("one")
		f.open(raw, true)
		var deadline time.Time
		if err := db.QueryRowContext(t.Context(), "SELECT expires_at FROM envelopes WHERE id='env'").Scan(&deadline); err != nil {
			t.Fatal(err)
		}
		if !f.cookie.Expires.Equal(deadline.Truncate(time.Second)) {
			t.Fatal("link outlives envelope")
		}
		f.now = deadline
		f.open(raw, false)
		f.call("GET", "/api/sign/session", "", 401)
		tick()
		f.count(1, "SELECT count(*) FROM envelopes WHERE status='expired'")
		f.count(1, "SELECT count(*) FROM mail_outbox WHERE kind=? AND to_addr='sender@example.test'", mail.KindExpired)
		f.count(0, "SELECT count(*) FROM signer_links")
	})
}

func TestDocumentIntegrity(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		f.send("{}")
		f.open(f.copy("one"), true)
		f.exec("UPDATE document_versions SET sha256=?", strings.Repeat("0", 64))
		w := f.call("GET", "/api/sign/document", "", 500)
		if strings.Contains(w.Body.String(), "%PDF-") {
			t.Fatal("released unverified bytes")
		}
	})
}

// A failure inserting the last job must undo the signature, field values, audit
// append and revocation. The same authenticated request can then be retried.
func TestFinalizeFailureRollsBackSignature(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		f.exec("UPDATE envelopes SET signing_order='parallel' WHERE id='env'")
		f.send("{}")
		f.open(f.copy("one"), true)
		f.accept()
		f.complete("one", 200)
		f.open(f.copy("two"), true)
		f.accept()
		if db.Dialect() == store.Postgres {
			f.exec(`CREATE FUNCTION fail_finalize() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'test finalize failure'; END; $$;
			CREATE TRIGGER fail_finalize BEFORE INSERT ON jobs FOR EACH ROW WHEN (NEW.kind='envelope.finalize') EXECUTE FUNCTION fail_finalize()`)
		} else {
			f.exec(`CREATE TRIGGER fail_finalize BEFORE INSERT ON jobs WHEN NEW.kind='envelope.finalize' BEGIN SELECT RAISE(ABORT,'test finalize failure'); END`)
		}
		f.complete("two", 500)
		f.count(0, "SELECT count(*) FROM signers WHERE id='two' AND status='signed'")
		f.count(0, "SELECT count(*) FROM fields WHERE signer_id='two' AND value IS NOT NULL")
		f.count(1, "SELECT count(*) FROM signer_links WHERE signer_id='two'")
		f.count(0, "SELECT count(*) FROM jobs WHERE id='signing.signed:two'")
		if db.Dialect() == store.Postgres {
			f.exec("DROP TRIGGER fail_finalize ON jobs")
		} else {
			f.exec("DROP TRIGGER fail_finalize")
		}
		f.complete("two", 200)
		f.count(1, "SELECT count(*) FROM jobs WHERE kind='envelope.finalize'")
	})
}

func TestRegisteredWorkersDeliverMail(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		f.send("{}")
		q := jobs.New(db, jobs.Options{PollInterval: 5 * time.Millisecond, Workers: 1})
		if err := f.s.Register(q); err != nil {
			t.Fatal(err)
		}
		if err := f.outbox.Register(q); err != nil {
			t.Fatal(err)
		}
		if err := f.s.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := q.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := q.Stop(ctx); err != nil {
				t.Error(err)
			}
		})
		deadline := time.Now().Add(10 * time.Second)
		for f.memory.Count() == 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if err := q.Stop(ctx); err != nil {
			t.Fatal(err)
		}
		sent := f.memory.Sent()
		if len(sent) != 1 || sent[0].Kind != mail.KindSigningRequest {
			t.Fatal("registered workers did not deliver the invitation")
		}
		match := mailedLink.FindStringSubmatch(sent[0].Text)
		if len(match) != 2 {
			t.Fatal("delivered invitation has no signing link")
		}
		f.tokens = append(f.tokens, match[1])
		f.open(match[1], true)
		f.count(1, "SELECT count(*) FROM jobs WHERE kind='signing.tick' AND done_at IS NULL AND dead_at IS NULL")
	})
}

func TestStaleSigningPage(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		f.exec("UPDATE envelopes SET signing_order='parallel' WHERE id='env'")
		f.send("{}")
		f.open(f.copy("one"), true)
		first := f.page
		f.open(f.copy("two"), true)
		second := f.page
		run := func() {
			f.call("GET", "/api/sign/document", "", 409)
			f.post("/api/sign/consent", `{"accepted":true}`, 409)
			f.post("/api/sign/decline", `{"reason":"wrong tab"}`, 409)
			f.post("/api/sign/complete", `{"fields":[]}`, 409)
			f.post("/api/sign/verify-access-code", `{"code":"1234"}`, 409)
			f.post("/api/sign/email-code", "", 409)
			f.post("/api/sign/email-code", `{"code":"1234"}`, 409)
		}
		f.page = first
		run()
		f.page = second
		f.page.EnvelopeID = "sr_different"
		run()
		f.page = view{}
		run()
		f.count(0, "SELECT count(*) FROM signer_sessions WHERE consented_at IS NOT NULL OR email_hash IS NOT NULL")
		f.page = second
		f.accept()
	})
}

func TestSignerUserAgentLimit(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("User-Agent", strings.Repeat("a", 511)+"é")
	if got := requestEvidence(r).agent; len(got) > 512 || !utf8.ValidString(got) {
		t.Fatalf("invalid user agent length %d", len(got))
	}
}
