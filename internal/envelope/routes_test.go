package envelope

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/pdfrepair"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
	"github.com/go-pdf/fpdf"
	"golang.org/x/crypto/bcrypt"
)

type fixture struct {
	t   *testing.T
	db  *store.DB
	s   *Service
	mux *http.ServeMux
	a   actor.Actor
	dir string
}

func setup(t *testing.T, db *store.DB) *fixture {
	t.Helper()
	dir := t.TempDir()
	disk, err := blob.NewDisk(dir)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, db: db, s: New(db, blob.Tracked(disk, "disk", store.BlobRegistry{DB: db})), mux: http.NewServeMux(), a: actor.Actor{OrgID: "acme", UserID: "sender", Via: actor.ViaSession}, dir: dir}
	f.s.Routes(f.mux)
	for _, org := range []string{"acme", "elsewhere"} {
		f.exec("INSERT INTO organizations (id,name,slug,created_at) VALUES (?,?,?,?)", org, org, org, store.Now())
	}
	f.exec("INSERT INTO users (id,email,email_verified,created_at) VALUES (?,?,?,?)", "sender", "me@example.test", true, store.Now())
	return f
}
func (f *fixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(f.t.Context(), q, args...); err != nil {
		f.t.Fatal(err)
	}
}
func (f *fixture) request(method, path, ct string, body []byte, want int) []byte {
	f.t.Helper()
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	r.Header.Set("Content-Type", ct)
	if f.a.OrgID != "" {
		r = r.WithContext(actor.With(f.t.Context(), f.a))
	}
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	if w.Code != want {
		f.t.Fatalf("%s %s got %d want %d: %.500s", method, path, w.Code, want, w.Body.Bytes())
	}
	return w.Body.Bytes()
}
func (f *fixture) json(method, path string, body any, want int) []byte {
	f.t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.request(method, path, "application/json", data, want)
}
func decode[T any](t *testing.T, data []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}
func envResponse(t *testing.T, data []byte) Envelope {
	return decode[struct{ Envelope Envelope }](t, data).Envelope
}
func testPDF(t *testing.T, encrypt bool) []byte {
	t.Helper()
	p := fpdf.New("P", "pt", "Letter", "")
	if encrypt {
		p.SetProtection(fpdf.CnProtectPrint, "pass", "owner")
	}
	p.AddPage()
	p.SetFont("Helvetica", "", 12)
	p.Text(50, 50, "Sign here")
	p.AddPageFormat("L", fpdf.SizeType{Wd: 612, Ht: 792})
	var out bytes.Buffer
	if err := p.Output(&out); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}
func (f *fixture) uploadPDF(path string, data []byte, want int) []byte {
	f.t.Helper()
	var b bytes.Buffer
	m := multipart.NewWriter(&b)
	part, err := m.CreateFormFile("file", "Letter.pdf")
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := part.Write(data); err != nil {
		f.t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		f.t.Fatal(err)
	}
	return f.request("POST", path, m.FormDataContentType(), b.Bytes(), want)
}
func (f *fixture) draft() Envelope {
	f.t.Helper()
	b := f.uploadPDF("/api/envelopes", testPDF(f.t, false), 201)
	return envResponse(f.t, b)
}
func field(id, signer, kind string) Placement {
	return Placement{ID: id, SignerID: signer, Type: kind, Page: 1, X: 0.1, Y: 0.2, Width: 0.3, Height: 0.1, Required: true}
}
func (f *fixture) prepared(order string) Envelope {
	f.t.Helper()
	e := f.draft()
	return envResponse(f.t, f.json("PATCH", "/api/envelopes/"+e.ID, map[string]any{
		"signing_order": order, "signers": []SignerInput{{ID: "a", Name: "Sender", Email: "me@example.test", Order: 1, IsMe: true}, {ID: "b", Name: "Buyer", Email: "buyer@example.test", Order: 2}, {ID: "c", Name: "Copy", Email: "cc@example.test", Role: "CC", Order: 3}},
		"fields": []Placement{field("one", "a", "signature"), field("two", "b", "signature")},
	}, 200))
}
func (f *fixture) events(id string) []audit.Event {
	f.t.Helper()
	events, err := audit.NewSQLStore(f.db).List(f.t.Context(), strings.TrimPrefix(id, "sr_"))
	if err != nil {
		f.t.Fatal(err)
	}
	if err = audit.Verify(events); err != nil {
		f.t.Fatal(err)
	}
	return events
}

func TestLifecycle(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		e := f.prepared("parallel")
		path := "/api/envelopes/" + e.ID
		if !strings.HasPrefix(e.ID, "sr_") || !strings.HasPrefix(e.Signers[0].ID, "sig_") || e.PageCount != 2 {
			t.Fatal(e)
		}
		oldVersion := e.VersionID
		// A newer version arriving after layout must not change what gets signed.
		f.exec(`INSERT INTO document_versions (id,document_id,blob_key,sha256,page_count,page_sizes,created_at) SELECT ?,document_id,blob_key,sha256,1,'[]',? FROM document_versions WHERE id=?`, store.NewID(), e.CreatedAt.Add(time.Minute), oldVersion)
		out := f.json("POST", path+"/send", map[string]any{"message": "Sign please", "expires_in_days": 3, "access_code": "a private code"}, 200)
		e = envResponse(t, out)
		if e.Status != "waiting" || e.VersionID != oldVersion || e.SentAt == nil || e.Signers[0].Status != "waiting" || e.Signers[1].Status != "waiting" || e.Signers[2].Status != "pending" || !e.HasCode || bytes.Contains(out, []byte("a private code")) {
			t.Fatal("invalid sent response")
		}
		var hash string
		if err := db.QueryRowContext(t.Context(), "SELECT access_code_hash FROM signers WHERE id=?", strings.TrimPrefix(e.Signers[0].ID, "sig_")).Scan(&hash); err != nil || bcrypt.CompareHashAndPassword([]byte(hash), []byte("a private code")) != nil {
			t.Fatal("access code not hashed correctly", err)
		}
		f.json("POST", path+"/send", map[string]any{}, 409)
		f.json("PATCH", path, map[string]any{"message": "late"}, 409)
		f.json("DELETE", path, nil, 409)
		download := f.request("GET", path+"/document?variant=original", "", nil, 200)
		if fmt.Sprintf("%x", sha256.Sum256(download)) != e.SHA {
			t.Fatal("download digest")
		}
		f.json("POST", path+"/void", map[string]any{"reason": " "}, 400)
		e = envResponse(t, f.json("POST", path+"/void", map[string]any{"reason": "superseded"}, 200))
		if e.Status != "voided" || e.VoidedAt == nil || *e.VoidReason != "superseded" {
			t.Fatal(e)
		}
		f.json("POST", path+"/void", map[string]string{"reason": "repeat"}, 409)
		events := f.events(e.ID)
		if len(events) != 3 || events[0].Action != audit.ActionEnvelopeCreated || events[1].Action != audit.ActionEnvelopeSent || events[2].Action != audit.ActionEnvelopeVoided {
			t.Fatal(events)
		}
		for _, kind := range []string{"envelope.notify_signers", "envelope.voided"} {
			var payload []byte
			if err := db.QueryRowContext(t.Context(), "SELECT payload FROM jobs WHERE kind=?", kind).Scan(&payload); err != nil {
				t.Fatal(err)
			}
			if decode[map[string]string](t, payload)["envelope_id"] != strings.TrimPrefix(e.ID, "sr_") {
				t.Fatal("wrong job id")
			}
		}
		// A damaged object yields only a JSON error; no PDF bytes are released.
		file := filepath.Join(f.dir, "documents", "acme", e.SHA+".pdf")
		if err := os.Chmod(file, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("tampered"), 0600); err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(f.request("GET", path+"/document", "", nil, 500), []byte("integrity_error")) {
			t.Fatal("missing integrity error")
		}
	})
}

func TestIsolationListAndDelete(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		e := f.draft()
		other := f.draft()
		path := "/api/envelopes/" + e.ID
		f.a.OrgID = "elsewhere"
		for _, r := range []struct {
			method, suffix string
			body           any
		}{
			{"GET", "", nil}, {"GET", "/document", nil}, {"PATCH", "", map[string]string{"title": "x"}}, {"DELETE", "", nil}, {"POST", "/send", map[string]string{}}, {"POST", "/void", map[string]string{"reason": "void"}}, {"POST", "/self-sign", map[string]string{}},
		} {
			f.json(r.method, path+r.suffix, r.body, 404)
		}
		f.json("POST", "/api/envelopes", map[string]string{"document_id": e.DocumentID}, 404)
		type list struct {
			Envelopes []Envelope
			Counts    map[string]int
			Next      string `json:"next_cursor"`
		}
		if got := decode[list](t, f.json("GET", "/api/envelopes", nil, 200)); len(got.Envelopes) != 0 || got.Counts["draft"] != 0 {
			t.Fatal(got)
		}
		f.a.OrgID = "acme"
		page := decode[list](t, f.json("GET", "/api/envelopes?status=draft&q=letter&limit=1", nil, 200))
		if len(page.Envelopes) != 1 || page.Next == "" || page.Counts["draft"] != 2 {
			t.Fatal(page)
		}
		two := decode[list](t, f.json("GET", "/api/envelopes?tab=draft&limit=1&cursor="+page.Next, nil, 200))
		if len(two.Envelopes) != 1 || two.Envelopes[0].ID == page.Envelopes[0].ID || two.Next != "" {
			t.Fatal(two)
		}
		f.json("DELETE", path, nil, 204)
		f.json("GET", path, nil, 404)
		if len(f.events(e.ID)) != 1 {
			t.Fatal("draft evidence removed")
		}
		f.json("GET", "/api/envelopes/"+other.ID, nil, 200)
		f.a.OrgID = ""
		f.json("GET", "/api/envelopes", nil, 401)
	})
}

func TestUploads(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		src := "# Agreement\n\n{{signature:Buyer:Sign here}}"
		doc := decode[struct{ Document Document }](t, f.json("POST", "/api/documents", map[string]string{"title": "Agreement", "markdown": src}, 201)).Document
		if doc.PageCount != 1 || len(doc.Suggestions) != 1 || doc.Sizes[0].Width < 590 || doc.Kind != "markdown" {
			t.Fatal(doc)
		}
		var saved string
		if err := db.QueryRowContext(t.Context(), "SELECT markdown_source FROM document_versions WHERE id=?", doc.VersionID).Scan(&saved); err != nil || saved != src {
			t.Fatal(saved, err)
		}
		e := envResponse(t, f.json("POST", "/api/envelopes", map[string]string{"document_id": doc.ID}, 201))
		if len(e.Fields) != 1 || e.Fields[0].Role != "Buyer" || e.Fields[0].Type != "signature" || e.Fields[0].SignerID != "" {
			t.Fatal(e.Fields)
		}
		doc = decode[struct{ Document Document }](t, f.uploadPDF("/api/documents", testPDF(t, false), 201)).Document
		if doc.PageCount != 2 || doc.Sizes[0] != (pageSize{612, 792}) || doc.Sizes[1] != (pageSize{792, 612}) {
			t.Fatal(doc.Sizes)
		}
		f.uploadPDF("/api/documents", []byte("fake"), 400)
		f.uploadPDF("/api/documents", []byte("%PDF-truncated"), 400)
		if !bytes.Contains(f.uploadPDF("/api/documents", testPDF(t, true), 400), []byte("encrypted PDFs")) {
			t.Fatal("expected encryption error")
		}
		f.uploadPDF("/api/documents", make([]byte, maxUpload+1), 413)
	})
}

// A damaged PDF is rewritten once at upload; the rewrite is stored as the original and the
// repair is recorded on the version. A sound PDF is stored byte for byte.
func TestUploadRepairsDamagedPDF(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		sound := testPDF(t, false)
		doc := decode[struct{ Document Document }](t, f.uploadPDF("/api/documents", sound, 201)).Document
		if doc.Repair != nil || doc.SHA != digest(sound) {
			t.Fatalf("sound PDF changed: repair=%v", doc.Repair)
		}
		// Point startxref at the wrong offset: readers that trust it cannot find the xref table.
		i := bytes.LastIndex(sound, []byte("startxref"))
		damaged := append(append([]byte{}, sound[:i]...), []byte("startxref\n12\n%%EOF\n")...)
		doc = decode[struct{ Document Document }](t, f.uploadPDF("/api/documents", damaged, 201)).Document
		if doc.Repair == nil || !doc.Repair.Repaired || doc.Repair.OriginalSHA256 != digest(damaged) || doc.Repair.RepairedSHA256 != doc.SHA {
			t.Fatalf("repair = %+v, sha %s", doc.Repair, doc.SHA)
		}
		if doc.PageCount != 2 || doc.Sizes[1] != (pageSize{792, 612}) {
			t.Fatalf("repaired pages %+v", doc.Sizes)
		}
		// Standalone uploads already have organisation evidence, before any envelope exists.
		var detail []byte
		if err := db.QueryRowContext(t.Context(), "SELECT detail FROM org_audit_events WHERE event_type='document.repaired' AND org_id=?", f.a.OrgID).Scan(&detail); err != nil {
			t.Fatal(err)
		}
		var event struct {
			Version string           `json:"document_version_id"`
			Repair  pdfrepair.Report `json:"repair"`
		}
		if err := json.Unmarshal(detail, &event); err != nil || event.Version != doc.VersionID || event.Repair.OriginalSHA256 != digest(damaged) || event.Repair.RepairedSHA256 != doc.SHA || len(event.Repair.Actions) == 0 {
			t.Fatal("missing upload-time repair evidence", err)
		}
		var n int
		if err := db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM org_audit_events").Scan(&n); err != nil || n != 1 {
			t.Fatalf("expected one upload evidence row for two uploads: %d, %v", n, err)
		}
		e := envResponse(t, f.json("POST", "/api/envelopes", map[string]string{"document_id": doc.ID}, 201))
		events, err := audit.NewSQLStore(db).List(t.Context(), strings.TrimPrefix(e.ID, "sr_"))
		if err != nil || len(events) != 1 || audit.Verify(events) != nil {
			t.Fatal("invalid draft evidence", err)
		}
		note, _ := events[0].Metadata["upload_repair"].(string)
		if !strings.Contains(note, digest(damaged)) || !strings.Contains(note, doc.SHA) || !strings.Contains(note, event.Repair.Actions[0]) {
			t.Fatal("draft missing upload repair evidence")
		}
		var report string
		if err := db.QueryRowContext(t.Context(), "SELECT repair_report FROM document_versions WHERE id=?", doc.VersionID).Scan(&report); err != nil || !strings.Contains(report, `"repaired":true`) {
			t.Fatal(report, err)
		}
		var none sql.NullString
		if err := db.QueryRowContext(t.Context(), "SELECT repair_report FROM document_versions WHERE sha256=?", digest(sound)).Scan(&none); err != nil || none.Valid {
			t.Fatal("sound upload has a repair report", none, err)
		}
	})
}

func TestSendValidation(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		e := f.draft()
		path := "/api/envelopes/" + e.ID
		f.json("POST", path+"/send", map[string]string{}, 400)
		signer := SignerInput{ID: "temp", Name: "Buyer", Email: "person@example.test", Order: 1}
		for _, tc := range []struct {
			name   string
			order  int
			fields []Placement
		}{
			{"no fields", 1, nil}, {"no signature", 1, []Placement{field("name", "temp", "text")}},
			{"unassigned required", 1, []Placement{field("signature", "temp", "signature"), field("orphan", "", "date")}},
			{"sequential gap", 2, []Placement{field("signature", "temp", "signature")}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				signer.Order = tc.order
				f.json("PATCH", path, map[string]any{"signing_order": "sequential", "signers": []SignerInput{signer}, "fields": tc.fields}, 200)
				f.json("POST", path+"/send", map[string]string{}, 400)
			})
		}
		if len(f.events(e.ID)) != 1 {
			t.Fatal("failed send wrote evidence")
		}
		var count int
		if err := db.QueryRowContext(context.Background(), "SELECT count(*) FROM jobs").Scan(&count); err != nil || count != 0 {
			t.Fatal(count, err)
		}
	})
}

func TestDraftPatch(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		e := f.draft()
		path := "/api/envelopes/" + e.ID
		expiry := store.Now().Add(48 * time.Hour)
		input := SignerInput{ID: "local-id", Name: "Recipient", Email: "recipient@example.test", Order: 1}
		body := map[string]any{
			"title": "Revised", "message": "Review", "reminder_interval_days": 2, "reminder_max": 4,
			"expires_at": expiry, "signers": []SignerInput{input}, "fields": []Placement{field("sig", input.ID, "signature")},
		}
		e = envResponse(t, f.json("PATCH", path, body, 200))
		if e.Title != "Revised" || e.Message != "Review" || e.ReminderDays != 2 || e.ReminderMax != 4 || !e.ExpiresAt.Equal(expiry) {
			t.Fatal(e)
		}
		id := e.Signers[0].ID
		e = envResponse(t, f.json("PATCH", path, body, 200))
		if e.Signers[0].ID != id || e.Fields[0].SignerID != id {
			t.Fatal("retry changed the identity of a recipient")
		}
		f.json("PATCH", path, map[string]any{"fields": []Placement{field("x", "sig_unknown", "date")}}, 404)
		f.json("PATCH", path, map[string]any{"signers": []SignerInput{{ID: "sig_unknown"}}}, 404)
		wrongPage := field("x", id, "signature")
		wrongPage.Page = 3
		f.json("PATCH", path, map[string]any{"fields": []Placement{wrongPage}}, 400)
		wrongBox := field("x", id, "signature")
		wrongBox.Width = .95
		f.json("PATCH", path, map[string]any{"fields": []Placement{wrongBox}}, 400)
		wrongPattern := field("x", id, "signature")
		wrongPattern.Pattern = "["
		f.json("PATCH", path, map[string]any{"fields": []Placement{wrongPattern}}, 400)
		signatureDefault := field("x", id, "signature")
		signatureDefault.DefaultValue = "Recipient"
		f.json("PATCH", path, map[string]any{"fields": []Placement{signatureDefault}}, 400)
		badDefault := field("x", id, "date")
		badDefault.DefaultValue = "tomorrow"
		f.json("PATCH", path, map[string]any{"fields": []Placement{badDefault}}, 400)
		e = envResponse(t, f.json("PATCH", path, map[string]any{"expires_at": store.Now().Add(-time.Hour)}, 200))
		if len(e.Fields) != 1 || e.Fields[0].ID != "sig" {
			t.Fatal("failed patch discarded fields")
		}
		f.json("POST", path+"/send", map[string]any{}, 400)
		e = envResponse(t, f.json("PATCH", path, map[string]any{"expires_at": nil}, 200))
		if e.ExpiresAt != nil {
			t.Fatal("expiry was not cleared")
		}
		e = envResponse(t, f.json("POST", path+"/send", map[string]any{}, 200))
		if e.ExpiresAt == nil || e.SentAt == nil || e.ExpiresAt.Sub(*e.SentAt) != 14*24*time.Hour {
			t.Fatal("expected a 14-day expiry")
		}
	})
}

func TestCreateIsOneTransaction(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		doc := decode[struct{ Document struct{ ID string } }](t, f.uploadPDF("/api/documents", testPDF(t, false), 201)).Document
		ctx := t.Context()
		signers := []SignerInput{{ID: "a", Name: "Buyer", Email: "buyer@example.test", Order: 1}}
		date := field("d", "a", "date")
		date.Required, date.DefaultValue = false, "2026-01-02"
		fields := []Placement{field("s", "a", "signature"), date}
		p := Patch{Signers: &signers, Fields: &fields}
		if _, err := f.s.Create(ctx, f.a, doc.ID, "", p, &SendOptions{ExpiresDays: new(int)}); err == nil {
			t.Fatal("expected an invalid expiry to fail the send")
		}
		var n int
		if err := db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM envelopes)+(SELECT count(*) FROM audit_events)+(SELECT count(*) FROM signers)+(SELECT count(*) FROM fields)").Scan(&n); err != nil || n != 0 {
			t.Fatalf("failed create left %d rows (%v)", n, err)
		}
		e, err := f.s.Create(ctx, f.a, doc.ID, "", p, &SendOptions{})
		if err != nil || e.Status != "waiting" || len(e.Events) != 2 || len(e.Fields) != 2 || e.Fields[0].DefaultValue != "2026-01-02" || e.Fields[0].Value != nil {
			t.Fatalf("create and send: %v %+v", err, e)
		}
	})
}

func TestRepairSlotWaitHonorsCancellation(t *testing.T) {
	for range cap(repairSlots) {
		repairSlots <- struct{}{}
		defer func() { <-repairSlots }()
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := repairUpload(ctx, []byte("%PDF-1.4")); !errors.Is(err, context.Canceled) {
		t.Fatalf("waiting for a repair slot: %v", err)
	}
}
