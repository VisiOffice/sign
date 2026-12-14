package signing

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
	"github.com/go-pdf/fpdf"
)

const origin = "https://sign.example.test"
const envPath = "/api/envelopes/sr_env"

type fixture struct {
	page   view
	t      *testing.T
	db     *store.DB
	s      *Service
	mux    *http.ServeMux
	memory *mail.MemoryTransport
	outbox *mail.Outbox
	now    time.Time
	cookie *http.Cookie
	org    string
	tokens []string
	logs   bytes.Buffer
}

func setup(t *testing.T, db *store.DB) *fixture {
	t.Helper()
	disk, err := blob.NewDisk(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, db: db, memory: mail.NewMemoryTransport(), mux: http.NewServeMux(), now: store.Now(), org: "org"}
	f.s, err = New(db, disk, origin, f.memory, Options{Now: func() time.Time { return f.now }})
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(&f.logs, nil))
	old := slog.Default()
	slog.SetDefault(logger)
	t.Cleanup(func() { slog.SetDefault(old) })
	f.outbox = mail.NewOutbox(db, f.s.DeliveryTransport(f.memory), mail.OutboxOptions{Logger: logger})
	f.s.envelopes.Routes(f.mux)
	f.s.Routes(f.mux)
	f.exec("INSERT INTO organizations(id,name,slug,created_at) VALUES('org','Example','example',?)", f.now)
	f.exec("INSERT INTO users(id,display_name,email,created_at) VALUES('sender','Sender','sender@example.test',?)", f.now)
	f.exec("INSERT INTO documents(id,org_id,title,source_kind,created_by,created_at) VALUES('doc','org','Offer','pdf','sender',?)", f.now)
	// Document parsing is covered by the envelope package. Store generated PDF bytes
	// here to exercise the signer's verified read against the sealed version digest.
	var pdf bytes.Buffer
	doc := fpdf.New("P", "pt", "Letter", "")
	doc.AddPage()
	if err = doc.Output(&pdf); err != nil {
		t.Fatal(err)
	}
	info, err := disk.Put(t.Context(), "original.pdf", &pdf, "application/pdf")
	if err != nil {
		t.Fatal(err)
	}
	f.exec("INSERT INTO document_versions(id,document_id,blob_key,sha256,page_count,page_sizes,created_at) VALUES('version','doc','original.pdf',?,1,'[]',?)", info.SHA256, f.now)
	f.exec(`INSERT INTO envelopes(id,org_id,document_id,document_version_id,created_by,title,signing_order,created_at,updated_at)
		VALUES('env','org','doc','version','sender','Offer','sequential',?,?)`, f.now, f.now)
	for i, id := range []string{"one", "two"} {
		f.exec("INSERT INTO signers(id,envelope_id,name,email,order_index) VALUES(?,'env',?,?,?)", id, id, id+"@example.test", i+1)
		f.exec(`INSERT INTO fields(id,envelope_id,signer_id,type,page,x,y,width,height,required) VALUES(?,'env',?,'signature',1,.1,.2,.3,.1,TRUE)`, "field-"+id, id)
	}
	return f
}

func (f *fixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(f.t.Context(), q, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) count(want int, q string, args ...any) {
	f.t.Helper()
	var n int
	if err := f.db.QueryRowContext(f.t.Context(), q, args...).Scan(&n); err != nil || n != want {
		f.t.Fatalf("count %d, want %d: %v (%s)", n, want, err, q)
	}
}

func (f *fixture) call(method, path, body string, status int) *httptest.ResponseRecorder {
	f.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Origin", origin)
	req.Header.Set("X-Envelope-ID", f.page.EnvelopeID)
	req.Header.Set("X-Signer-ID", f.page.Signer.ID)
	req.Header.Set("User-Agent", "Signing test browser")
	req.Header.Set("Content-Type", "application/json")
	if strings.HasPrefix(path, "/api/envelopes") && f.org != "" {
		req = req.WithContext(actor.With(f.t.Context(), actor.Actor{OrgID: f.org, UserID: "sender", Via: actor.ViaSession}))
	}
	if f.cookie != nil {
		req.AddCookie(f.cookie)
	}
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, req)
	if w.Code != status {
		f.t.Fatalf("%s returned %d, want %d: %.200s", method, w.Code, status, w.Body.Bytes())
	}
	for _, raw := range f.tokens {
		if strings.Contains(w.Body.String(), raw) || strings.Contains(w.Header().Get("Location"), raw) || strings.Contains(f.logs.String(), raw) {
			f.t.Fatal("signing token exposed")
		}
	}
	return w
}

func (f *fixture) post(path, body string, status int) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.call("POST", path, body, status)
}

func (f *fixture) send(body string) { f.t.Helper(); f.post(envPath+"/send", body, 200) }
func (f *fixture) job(kind, sid string) {
	f.t.Helper()
	buf, _ := json.Marshal(jobData{Envelope: "env", Signer: sid})
	if err := f.s.envelopeJob(f.t.Context(), jobs.Job{Kind: kind, Payload: buf}); err != nil {
		f.t.Fatal(kind, err)
	}
}

var mailedLink = regexp.MustCompile(`/sign/([a-zA-Z0-9_-]{43})(?:\s|$)`)

func (f *fixture) deliver(kind, sid string) string {
	f.t.Helper()
	var id string
	if err := f.db.QueryRowContext(f.t.Context(), "SELECT id FROM mail_outbox WHERE kind=? AND to_addr=? AND status='queued' ORDER BY id DESC LIMIT 1", kind, sid+"@example.test").Scan(&id); err != nil {
		f.t.Fatal(err)
	}
	data, _ := json.Marshal(map[string]string{"outbox_id": id})
	if err := f.outbox.HandleSend(f.t.Context(), jobs.Job{Payload: data, Attempt: 1, MaxAttempts: 3}); err != nil {
		f.t.Fatal(err)
	}
	msgs := f.memory.Sent()
	matches := mailedLink.FindStringSubmatch(msgs[len(msgs)-1].Text)
	if len(matches) != 2 {
		f.t.Fatal("missing bearer link in delivered mail")
	}
	raw := matches[1]
	f.tokens = append(f.tokens, raw)
	f.count(0, "SELECT count(*) FROM mail_outbox WHERE body_text LIKE ? OR body_html LIKE ?", "%"+raw+"%", "%"+raw+"%")
	f.count(1, "SELECT count(*) FROM signer_links WHERE token_hash=?", hash(raw))
	return raw
}

func (f *fixture) open(raw string, valid bool) {
	f.t.Helper()
	w := f.call("GET", "/sign/"+raw, "", 303)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" {
		f.t.Fatal("unsafe exchange headers")
	}
	loc := w.Header().Get("Location")
	if !valid {
		cookies := w.Result().Cookies()
		if loc != "/sign?error=link_invalid" || (f.cookie != nil && (len(cookies) != 1 || cookies[0].MaxAge >= 0 || cookies[0].Value != "")) || (f.cookie == nil && len(cookies) != 0) {
			f.t.Fatal("invalid link accepted")
		}
		return
	}
	if loc != "/sign" {
		f.t.Fatal("link exchange failed")
	}
	c := w.Result().Cookies()
	if len(c) != 1 || c[0].Name != cookieName || !c[0].Secure || !c[0].HttpOnly || c[0].Path != "/" || c[0].SameSite != http.SameSiteLaxMode || c[0].Domain != "" {
		f.t.Fatal("invalid cookie attributes")
	}
	f.cookie = c[0]
	f.page = readView(f.t, f.call("GET", "/api/sign/session", "", 200))
	f.count(1, "SELECT count(*) FROM signer_sessions WHERE id=?", hash(f.cookie.Value))
}

func readView(t *testing.T, w *httptest.ResponseRecorder) view {
	t.Helper()
	var result struct{ Session view }
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result.Session
}

func (f *fixture) copy(sid string) string {
	f.t.Helper()
	w := f.post(envPath+"/signers/sig_"+sid+"/link", "", 200)
	var res struct{ URL string }
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		f.t.Fatal(err)
	}
	raw, ok := strings.CutPrefix(res.URL, origin+"/sign/")
	if !ok || len(raw) != 43 {
		f.t.Fatal("invalid copy response")
	}
	f.tokens = append(f.tokens, raw)
	return raw
}

func (f *fixture) accept() {
	f.t.Helper()
	v := readView(f.t, f.post("/api/sign/consent", `{"accepted":true}`, 200))
	if v.Accepted == nil {
		f.t.Fatal("consent missing")
	}
}

func (f *fixture) complete(id string, want int) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.post("/api/sign/complete", `{"fields":[{"id":"field-`+id+`","value":"My signature"}]}`, want)
}

func TestSequentialSigning(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		q := jobs.New(db, jobs.Options{})
		if err := f.s.Register(q); err != nil {
			t.Fatal(err)
		}
		f.exec("INSERT INTO signers(id,envelope_id,name,email,order_index,role) VALUES('cc','env','Records','cc@example.test',3,'CC')")
		f.send(`{"expires_in_days":3}`)
		var job jobs.Job
		var payload string
		if err := db.QueryRowContext(t.Context(), "SELECT id,kind,payload FROM jobs WHERE kind='envelope.notify_signers'").Scan(&job.ID, &job.Kind, &payload); err != nil {
			t.Fatal(err)
		}
		job.Payload = json.RawMessage(payload)
		for range 2 {
			if err := f.s.envelopeJob(t.Context(), job); err != nil {
				t.Fatal(err)
			}
		}
		f.count(1, "SELECT count(*) FROM mail_outbox")
		f.post(envPath+"/signers/sig_two/link", "", 409)
		first := f.deliver(mail.KindSigningRequest, "one")
		f.open(first, true)
		v := readView(t, f.call("GET", "/api/sign/session", "", 200))
		if v.Signer.ID != "sig_one" || v.EnvelopeID != "sr_env" || v.Title != "Offer" || v.SenderName != "Sender" || len(v.Fields) != 1 || len(v.Readonly) != 0 || v.Pages != 1 || v.Status != "active" {
			t.Fatal("wrong signing session")
		}
		if !strings.HasPrefix(f.call("GET", "/api/sign/document", "", 200).Body.String(), "%PDF-") {
			t.Fatal("missing PDF")
		}
		f.complete("one", 409)
		f.accept()
		f.complete("two", 404)
		before, err := audit.NewSQLStore(db).List(t.Context(), "env")
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range before {
			if e.Metadata["operation"] == "authorize_signature" {
				t.Error("rejected submission authorized")
			}
		}
		v = readView(t, f.complete("one", 200))
		if v.Completed == nil || v.Status != "completed" {
			t.Fatal("missing completed snapshot")
		}
		f.open(first, false)
		f.call("GET", "/api/sign/session", "", 401)
		f.count(0, "SELECT count(*) FROM jobs WHERE kind='envelope.finalize'")
		for range 2 {
			f.job("signing.signed", "one")
		}
		f.count(1, "SELECT count(*) FROM mail_outbox WHERE kind=?", mail.KindSignerCompleted)
		second := f.deliver(mail.KindSigningRequest, "two")
		f.open(second, true)
		v = readView(t, f.call("GET", "/api/sign/session", "", 200))
		if len(v.Readonly) != 1 || len(v.Fields) != 1 || v.Readonly[0].SignerID != "sig_one" {
			t.Fatal("wrong previous signer fields")
		}
		f.accept()
		f.complete("two", 200)
		f.count(1, "SELECT count(*) FROM jobs WHERE kind='envelope.finalize'")
		f.count(0, "SELECT count(*) FROM signer_links")
		f.job("signing.signed", "two")
		f.job("envelope.notify_signers", "")
		f.count(1, "SELECT count(*) FROM jobs WHERE kind='envelope.finalize'")
		f.count(2, "SELECT count(*) FROM mail_outbox WHERE kind=?", mail.KindSignerCompleted)
		who := actor.Actor{Via: actor.ViaSession, UserID: "sender", OrgID: f.org}
		message := "too late"
		var state envelope.StateError
		if _, err := f.s.envelopes.Correct(t.Context(), who, "env", envelope.Correction{Message: &message}); !errors.As(err, &state) {
			t.Errorf("correction after last signature: %v", err)
		}
		if _, err := f.s.envelopes.Void(t.Context(), who, "env", message); !errors.As(err, &state) {
			t.Errorf("void after last signature: %v", err)
		}
		f.open(second, false)
		ev, err := audit.NewSQLStore(db).List(t.Context(), "env")
		if err != nil {
			t.Fatal(err)
		}
		if err = audit.Verify(ev); err != nil {
			t.Fatal(err)
		}
		for _, e := range ev {
			switch e.Action {
			case audit.ActionSignerReminded:
				if e.Metadata["purpose"] == "invitation" && (e.Actor.Kind != audit.ActorSystem || e.Metadata["signer_id"] == nil) {
					t.Error("worker invitation attribution")
				}
			case audit.ActionSignerViewed, audit.ActionSignerConsent:
				if e.IP != "192.0.2.1" || e.UserAgent != "Signing test browser" || e.Actor.Kind != audit.ActorSigner {
					t.Fatal("missing request evidence")
				}
			}
		}
		f.open("invalid", false)
	})
}

func TestSequentialURLInvitations(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		sender := actor.Actor{OrgID: f.org, UserID: "sender", Via: actor.ViaSession}
		_, err := f.s.envelopes.Send(t.Context(), sender, "env", envelope.SendOptions{URLSigners: []string{"one", "two"}})
		if err != nil {
			t.Fatal(err)
		}
		for _, sid := range []string{"one", "two"} {
			// The queue can run before the create response or signing_url call.
			f.job("envelope.notify_signers", "")
			f.count(0, "SELECT COUNT(*) FROM mail_outbox WHERE kind=?", mail.KindSigningRequest)
			f.open(f.copy(sid), true)
			f.accept()
			f.complete(sid, 200)
			f.job("signing.signed", sid)
		}
		f.count(0, "SELECT COUNT(*) FROM mail_outbox WHERE kind=?", mail.KindSigningRequest)
		f.count(2, "SELECT COUNT(*) FROM mail_outbox WHERE kind=?", mail.KindSignerCompleted)
		f.count(1, "SELECT COUNT(*) FROM jobs WHERE kind='envelope.finalize'")
		events, err := audit.NewSQLStore(db).List(t.Context(), "env")
		if err != nil || audit.Verify(events) != nil {
			t.Fatal("invalid sequential signing trail", err)
		}
		var signed []string
		for _, e := range events {
			if e.Action == audit.ActionSignerSigned {
				signed = append(signed, e.Actor.ID)
			}
		}
		if !slices.Equal(signed, []string{"one", "two"}) {
			t.Fatalf("signed events in order = %v", signed)
		}
	})
}

func TestSignerFieldDefaults(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		f.exec(`INSERT INTO fields(id,envelope_id,signer_id,type,page,x,y,width,height,required,default_value)
			VALUES('city','env','one','text',1,.1,.3,.3,.1,TRUE,'Paris'),
			      ('check','env','one','checkbox',1,.1,.4,.3,.1,FALSE,'true'),
			      ('note','env','one','text',1,.1,.5,.3,.1,FALSE,'Optional'),
			      ('other','env','two','text',1,.1,.6,.3,.1,FALSE,'Private')`)
		f.send("{}")
		f.open(f.copy("one"), true)
		v := readView(t, f.call("GET", "/api/sign/session", "", 200))
		defaults := map[string]string{"field-one": "", "city": "Paris", "check": "true", "note": "Optional"}
		if len(v.Fields) != len(defaults) || len(v.Readonly) != 0 {
			t.Fatal("unexpected signer's fields")
		}
		for _, field := range v.Fields {
			if want, ok := defaults[field.ID]; !ok || field.DefaultValue != want || field.Value != nil {
				t.Fatalf("field %s default %q, signed value %v", field.ID, field.DefaultValue, field.Value)
			}
		}
		f.accept()
		f.post("/api/sign/complete", `{"fields":[{"id":"field-one","value":"Signed"},{"id":"city","value":"Lyon"},{"id":"check","value":"true"},{"id":"note","value":""}]}`, 200)
		f.open(f.copy("two"), true)
		v = readView(t, f.call("GET", "/api/sign/session", "", 200))
		recorded := map[string]string{"field-one": "Signed", "city": "Lyon", "check": "true", "note": ""}
		if len(v.Readonly) != len(recorded) {
			t.Fatal("missing readonly fields")
		}
		for _, field := range v.Readonly {
			if want, ok := recorded[field.ID]; !ok || field.DefaultValue != "" || field.Value == nil || *field.Value != want {
				t.Fatalf("unexpected readonly field %s", field.ID)
			}
		}
	})
}

// Automatic reminders are invitations by email, so a URL signer never gets one.
func TestURLSignerGetsNoAutomaticReminders(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		f.exec("UPDATE envelopes SET reminder_interval_days=1,reminder_max=3 WHERE id='env'")
		sender := actor.Actor{OrgID: f.org, UserID: "sender", Via: actor.ViaSession}
		if _, err := f.s.envelopes.Send(t.Context(), sender, "env", envelope.SendOptions{URLSigners: []string{"one"}}); err != nil {
			t.Fatal(err)
		}
		f.job("envelope.notify_signers", "")
		f.copy("one")
		f.now = f.now.Add(3 * 24 * time.Hour)
		f.job("signing.maintain", "")
		f.count(0, "SELECT COUNT(*) FROM mail_outbox WHERE kind IN (?,?)", mail.KindReminder, mail.KindSigningRequest)
	})
}
