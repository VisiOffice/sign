package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-pdf/fpdf"

	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

// The tests in this file drive the real server over HTTP the way the web app and a signer's
// browser do (cookie jars, Origin headers, redirects not followed), with the real job queue
// running, mail captured by a memory transport, and files on disk.

const signerCookie = "__Host-visisign-signer"

// knownBug skips a test that shows an integration bug a package outside internal/server must
// fix. Set VISISIGN_E2E_KNOWN_BUGS=1 to run it (it fails until the fix lands); remove the call
// with the fix.
func knownBug(t *testing.T, what string) {
	t.Helper()
	if os.Getenv("VISISIGN_E2E_KNOWN_BUGS") == "" {
		t.Skip("known bug, fix pending outside internal/server: " + what)
	}
}

// startQueue runs the job queue until the test ends.
func (a *app) startQueue() {
	a.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	if err := a.queue.Start(ctx); err != nil {
		a.t.Fatal(err)
	}
	a.t.Cleanup(func() {
		cancel()
		stop, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		if err := a.queue.Stop(stop); err != nil {
			a.t.Errorf("stopping queue: %v", err)
		}
	})
}

// drain waits until no job is due or running, and fails on any job that failed.
func (a *app) drain() {
	a.t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(20 * time.Second)
	quiet := 0
	for {
		var failed, lastErr string
		err := a.db.QueryRowContext(ctx, `SELECT kind, coalesce(last_error,'') FROM jobs
			WHERE dead_at IS NOT NULL OR (done_at IS NULL AND last_error IS NOT NULL) LIMIT 1`).Scan(&failed, &lastErr)
		if err == nil {
			a.t.Fatalf("job %s failed: %s", failed, lastErr)
		}
		var n int
		if err := a.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs WHERE done_at IS NULL AND dead_at IS NULL AND run_at <= ?`,
			store.Now()).Scan(&n); err != nil {
			a.t.Fatal(err)
		}
		if n == 0 {
			if quiet++; quiet >= 3 {
				return
			}
		} else {
			quiet = 0
		}
		if time.Now().After(deadline) {
			a.t.Fatalf("job queue did not drain: %d jobs due", n)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// mailTo returns the captured emails of a kind to an address, in send order.
func (a *app) mailTo(kind, email string) []mail.Message {
	var out []mail.Message
	for _, m := range a.mail.Sent() {
		if m.Kind == kind && strings.EqualFold(m.To.Email, email) {
			out = append(out, m)
		}
	}
	return out
}

var signLink = regexp.MustCompile(`/sign/([A-Za-z0-9_-]{43})\b`)

// linkToken reads the signing link's token from an email, checking the HTML part carries the
// same link.
func linkToken(t *testing.T, m mail.Message) string {
	t.Helper()
	got := signLink.FindStringSubmatch(m.Text)
	if got == nil {
		t.Fatalf("no signing link in %s email to %s:\n%s", m.Kind, m.To.Email, m.Text)
	}
	if !strings.Contains(m.HTML, "/sign/"+got[1]) {
		t.Fatalf("HTML part of %s email lacks the text part's link", m.Kind)
	}
	if strings.Contains(m.Text+m.HTML, "pending-") || strings.Contains(m.Text, "VisiSign signing delivery") {
		t.Fatalf("%s email still carries the outbox delivery reference", m.Kind)
	}
	return got[1]
}

// cookie returns a cookie this browser holds for the app.
func (a *app) cookie(name string) string {
	u, _ := url.Parse(a.base + "/")
	for _, c := range a.client.Jar.Cookies(u) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

// openLink follows a signing link as a browser does and returns the signer session cookie.
func (a *app) openLink(token string) string {
	a.t.Helper()
	res, _ := a.do("GET", "/sign/"+token, "", nil, "Origin", "")
	if res.StatusCode != http.StatusSeeOther {
		a.t.Fatalf("GET signing link = %d, want 303", res.StatusCode)
	}
	loc := res.Header.Get("Location")
	if loc != "/sign" {
		a.t.Fatalf("signing link redirects to %q, want /sign", loc)
	}
	if strings.Contains(loc, token) {
		a.t.Fatal("redirect carries the token")
	}
	if res.Header.Get("Referrer-Policy") != "no-referrer" {
		a.t.Errorf("signing link Referrer-Policy %q", res.Header.Get("Referrer-Policy"))
	}
	session := a.cookie(signerCookie)
	if len(session) != 43 {
		a.t.Fatalf("no signer session cookie after the link (got %q)", session)
	}
	// The SPA serves the page the link lands on.
	res, body := a.do("GET", "/sign", "", nil, "Origin", "")
	if res.StatusCode != 200 || !bytes.Contains(body, []byte("<title>VisiSign</title>")) {
		a.t.Fatalf("GET /sign = %d %q", res.StatusCode, body)
	}
	checkSecurityHeaders(a.t, "/sign", res.Header, "no-referrer")
	return session
}

// signingSession is GET /api/sign/session's answer.
type signingSession struct {
	EnvelopeID  string `json:"envelope_id"`
	Title       string `json:"envelope_title"`
	SenderEmail string `json:"sender_email"`
	Status      string
	PageCount   int    `json:"page_count"`
	ConsentText string `json:"consent_text"`
	Signer      struct{ ID, Name, Email, Status string }
	Fields      []struct {
		ID, Type string
		Page     int
	}
	ReadonlyFields []struct{ ID string } `json:"readonly_fields"`
	DownloadURL    *string               `json:"download_url"`
	CertificateURL *string               `json:"certificate_url"`
}

func (a *app) signingSession(want int) signingSession {
	a.t.Helper()
	var out struct{ Session signingSession }
	a.json("GET", "/api/sign/session", nil, want, &out)
	return out.Session
}

// twoPagePDF is a two-page Letter PDF made here.
func twoPagePDF(t *testing.T) []byte {
	t.Helper()
	p := fpdf.New("P", "pt", "Letter", "")
	p.SetFont("Helvetica", "", 12)
	p.AddPage()
	p.Text(72, 72, "Services Agreement, page 1: the parties agree.")
	p.AddPage()
	p.Text(72, 72, "Services Agreement, page 2: signatures.")
	var out bytes.Buffer
	if err := p.Output(&out); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// signaturePNG is a drawn signature as the signing page sends it: a PNG data URL.
func signaturePNG(t *testing.T) string {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 240, 60))
	for x := 10; x < 230; x++ {
		y := 30 + (x%40-20)/2
		img.Set(x, y, color.Black)
		img.Set(x, y+1, color.Black)
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// envelopeView is the part of GET /api/envelopes/{id} the tests read.
type envelopeView struct {
	ID             string
	Status         string
	DocumentSHA    string  `json:"document_sha256"`
	SignedSHA      *string `json:"signed_document_sha256"`
	CertificateSHA *string `json:"certificate_sha256"`
	Signers        []struct{ ID, Name, Email, Status string }
	Events         []struct {
		Type string `json:"event_type"`
		Prev string `json:"prev_hash"`
		Hash string `json:"event_hash"`
	} `json:"audit_events"`
}

func (a *app) envelope(id string) envelopeView {
	a.t.Helper()
	var out struct{ Envelope envelopeView }
	a.json("GET", "/api/envelopes/"+id, nil, 200, &out)
	return out.Envelope
}

// people in the flows below.
var (
	sender  = mail.Address{Name: "Ada Admin", Email: "ada@example.test"}
	signer1 = mail.Address{Name: "Sam Signer", Email: "sam@example.test"}
	signer2 = mail.Address{Name: "Tess Second", Email: "tess@example.test"}
)

// flow is one envelope sent by the signed-in sender to two signers in sequential order.
type flow struct {
	*app
	id       string // "sr_…"
	original []byte
	secrets  []string // tokens and session ids that must never be logged
}

// sendTwoSigners runs setup, uploads a two-page PDF, drafts an envelope for signer1 then
// signer2 with every kind of field, and sends it. patch is merged into the draft PATCH.
func sendTwoSigners(t *testing.T, a *app, patch map[string]any) *flow {
	t.Helper()
	setup := a.setupToken()
	var me struct{ User struct{ Email string } }
	a.json("POST", "/api/auth/setup", map[string]string{
		"token": setup, "name": sender.Name, "email": sender.Email, "org_name": "Example Ltd",
	}, 200, &me)
	f := &flow{app: a, original: twoPagePDF(t)}
	f.secrets = append(f.secrets, setup, a.cookie("visisign-session"), a.cookie("__Host-visisign-session"))

	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	part, err := mw.CreateFormFile("file", "Services Agreement.pdf")
	if err != nil {
		t.Fatal(err)
	}
	part.Write(f.original)
	mw.Close()
	res, data := a.do("POST", "/api/documents", mw.FormDataContentType(), form.Bytes())
	if res.StatusCode != 201 {
		t.Fatalf("upload = %d: %s", res.StatusCode, data)
	}
	var doc struct {
		Document struct {
			ID        string
			PageCount int `json:"page_count"`
		}
	}
	if err := json.Unmarshal(data, &doc); err != nil || doc.Document.PageCount != 2 {
		t.Fatalf("upload answered %s", data)
	}

	var env struct{ Envelope envelopeView }
	a.json("POST", "/api/envelopes", map[string]string{"document_id": doc.Document.ID}, 201, &env)
	f.id = env.Envelope.ID

	fields := []map[string]any{}
	for i, s := range []string{"s1", "s2"} {
		y := 0.2 + 0.35*float64(i)
		add := func(id, typ string, page int, x, y, w, h float64, label string) {
			fields = append(fields, map[string]any{
				"id": s + "-" + id, "signer_id": s, "type": typ, "page": page,
				"x": x, "y": y, "width": w, "height": h, "required": true, "label": label,
			})
		}
		add("initials", "initials", 1, 0.8, 0.85+0.05*float64(i), 0.1, 0.04, "Initials")
		add("signature", "signature", 2, 0.1, y, 0.35, 0.08, "Signature")
		add("date", "date", 2, 0.55, y, 0.2, 0.04, "Date")
		add("name", "text", 2, 0.1, y+0.1, 0.35, 0.04, "Full name")
		add("agree", "checkbox", 2, 0.55, y+0.1, 0.04, 0.04, "I agree")
	}
	body := map[string]any{
		"signing_order": "sequential",
		"signers": []map[string]any{
			{"id": "s1", "name": signer1.Name, "email": signer1.Email, "order": 1},
			{"id": "s2", "name": signer2.Name, "email": signer2.Email, "order": 2},
		},
		"fields": fields,
	}
	for k, v := range patch {
		body[k] = v
	}
	a.json("PATCH", "/api/envelopes/"+f.id, body, 200, &env)
	if len(env.Envelope.Signers) != 2 {
		t.Fatalf("draft signers %+v", env.Envelope.Signers)
	}
	a.json("POST", "/api/envelopes/"+f.id+"/send", map[string]any{"message": "Please sign the agreement."}, 200, &env)
	if env.Envelope.Status != "waiting" || env.Envelope.DocumentSHA != sha(f.original) {
		t.Fatalf("sent envelope %+v", env.Envelope)
	}
	a.startQueue()
	a.drain()
	return f
}

// open reads the latest signing-request email to who, opens its link in a fresh browser and
// returns that browser.
func (f *flow) open(who mail.Address) *app {
	f.t.Helper()
	got := f.mailTo(mail.KindSigningRequest, who.Email)
	if len(got) == 0 {
		f.t.Fatalf("no signing request to %s", who.Email)
	}
	token := linkToken(f.t, got[len(got)-1])
	b := f.browser()
	session := b.openLink(token)
	f.secrets = append(f.secrets, token, session)
	return b
}

// sign consents and completes every field of the signer's turn in browser b.
func (f *flow) sign(b *app, who mail.Address) {
	f.t.Helper()
	s := b.signingSession(200)
	if s.Signer.Email != who.Email || s.EnvelopeID != f.id || s.PageCount != 2 || s.SenderEmail != sender.Email {
		f.t.Fatalf("signing session %+v", s)
	}
	if len(s.Fields) != 5 {
		f.t.Fatalf("%s sees %d fields, want 5: %+v", who.Email, len(s.Fields), s.Fields)
	}
	// The signer reads the document they sign.
	res, pdf := b.do("GET", "/api/sign/document", "", nil, "Origin", "")
	if res.StatusCode != 200 || !bytes.Equal(pdf, f.original) {
		f.t.Fatalf("signer document = %d (%d bytes)", res.StatusCode, len(pdf))
	}
	// Completing before consent is refused.
	b.json("POST", "/api/sign/complete", map[string]any{"fields": []any{}}, 409, nil)
	var consented struct{ Session signingSession }
	b.json("POST", "/api/sign/consent", map[string]bool{"accepted": true}, 200, &consented)
	if consented.Session.ConsentText == "" {
		f.t.Fatal("no consent text")
	}
	sig := signaturePNG(f.t)
	var values []map[string]any
	for _, fl := range s.Fields {
		v := map[string]any{"id": fl.ID}
		switch fl.Type {
		case "signature":
			v["value"] = ""
			v["signature_data_url"] = sig
		case "initials":
			v["value"] = initials(who.Name)
		case "date":
			v["value"] = "2026-12-13"
		case "text":
			v["value"] = who.Name
		case "checkbox":
			v["value"] = "true"
		}
		values = append(values, v)
	}
	var done struct{ Session signingSession }
	b.json("POST", "/api/sign/complete", map[string]any{"fields": values}, 200, &done)
	if done.Session.Signer.Status != "signed" {
		f.t.Fatalf("after complete: %+v", done.Session.Signer)
	}
}

func initials(name string) string {
	var out string
	for _, w := range strings.Fields(name) {
		out += w[:1]
	}
	return out
}

// checkLogs fails on any error logged and if any token or session id appears in the captured logs. The setup token is
// logged once by design (the operator's first-run link) and is allowed only in that line.
func (f *flow) checkLogs() {
	f.t.Helper()
	for _, l := range f.logs.lines(f.t) {
		b, _ := json.Marshal(l)
		line := string(b)
		if l["level"] == "ERROR" {
			f.t.Errorf("error logged: %s", line)
		}
		for i, s := range f.secrets {
			if s == "" {
				continue
			}
			if i == 0 {
				if msg, _ := l["msg"].(string); strings.HasPrefix(msg, "first-run setup:") {
					continue
				}
			}
			if strings.Contains(line, s) {
				f.t.Fatalf("secret %d found in log line %s", i, line)
			}
		}
	}
}

// TestSigningFlow is the whole product flow: setup, upload, sequential draft with two signers,
// send, both sign by emailed link, finalize, download and check the evidence.
func TestSigningFlow(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		a := newAppOn(t, db)
		f := sendTwoSigners(t, a, nil)
		ctx := context.Background()

		// Only the first signer is asked to sign.
		if n := len(a.mailTo(mail.KindSigningRequest, signer1.Email)); n != 1 {
			t.Fatalf("%d signing requests to the first signer, want 1", n)
		}
		if n := len(a.mailTo(mail.KindSigningRequest, signer2.Email)); n != 0 {
			t.Fatalf("second signer emailed before their turn (%d)", n)
		}
		b1 := f.open(signer1)
		f.sign(b1, signer1)
		a.drain()

		// The first signer's session ends with their turn; the second signer is asked now.
		b1.signingSession(401)
		if n := len(a.mailTo(mail.KindSignerCompleted, signer1.Email)); n != 1 {
			t.Fatalf("%d signer_completed emails to the first signer, want 1", n)
		}
		if n := len(a.mailTo(mail.KindSigningRequest, signer2.Email)); n != 1 {
			t.Fatalf("%d signing requests to the second signer, want 1", n)
		}
		b2 := f.open(signer2)
		if s := b2.signingSession(200); len(s.ReadonlyFields) != 5 {
			t.Errorf("second signer sees %d of the first signer's filled fields, want 5", len(s.ReadonlyFields))
		}
		f.sign(b2, signer2)
		a.drain()

		env := a.envelope(f.id)
		if env.Status != "completed" {
			t.Fatalf("envelope status %q after both signed, want completed", env.Status)
		}
		for _, s := range env.Signers {
			if s.Status != "signed" {
				t.Errorf("signer %s status %q", s.Email, s.Status)
			}
		}

		// The finished files, through the app API.
		res, signed := a.do("GET", "/api/envelopes/"+f.id+"/signed.pdf", "", nil)
		if res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/pdf" {
			t.Fatalf("signed.pdf = %d %s", res.StatusCode, signed)
		}
		res, cert := a.do("GET", "/api/envelopes/"+f.id+"/certificate.pdf", "", nil)
		if res.StatusCode != 200 || !bytes.HasPrefix(cert, []byte("%PDF-")) {
			t.Fatalf("certificate.pdf = %d", res.StatusCode)
		}
		if !bytes.HasPrefix(signed, f.original) || len(signed) <= len(f.original) {
			t.Fatal("the signed PDF does not begin with the original bytes (stamping must be an incremental update)")
		}
		var recorded string
		if err := db.QueryRowContext(ctx, "SELECT sha256 FROM finished_files WHERE envelope_id=? AND filename='signed.pdf'",
			strings.TrimPrefix(f.id, "sr_")).Scan(&recorded); err != nil {
			t.Fatal(err)
		}
		if recorded != sha(signed) {
			t.Fatalf("signed.pdf SHA-256 %s, recorded %s", sha(signed), recorded)
		}

		// The original is unchanged and still served.
		res, orig := a.do("GET", "/api/envelopes/"+f.id+"/document", "", nil)
		if res.StatusCode != 200 || !bytes.Equal(orig, f.original) {
			t.Fatalf("original download = %d", res.StatusCode)
		}

		checkPDFs(t, signed, cert, []mail.Address{signer1, signer2}, signer1.Name, signer2.Name, "13 December 2026")

		// The audit chain verifies, from the store and as the API shows it.
		events, err := audit.NewSQLStore(db).List(ctx, strings.TrimPrefix(f.id, "sr_"))
		if err != nil {
			t.Fatal(err)
		}
		if err := audit.Verify(events); err != nil {
			t.Fatalf("audit chain: %v", err)
		}
		actions := map[audit.Action]int{}
		for _, e := range events {
			actions[e.Action]++
		}
		for _, want := range []audit.Action{audit.ActionEnvelopeCreated, audit.ActionEnvelopeSent, audit.ActionSignerConsent,
			audit.ActionSignerViewed, audit.ActionSignerSigned, audit.ActionEnvelopeFinalized} {
			if actions[want] == 0 {
				t.Errorf("no %s event in the audit trail: %v", want, actions)
			}
		}
		if actions[audit.ActionSignerSigned] != 2 || actions[audit.ActionEnvelopeFinalized] != 1 {
			t.Errorf("audit actions %v", actions)
		}
		if len(env.Events) != len(events) {
			t.Errorf("API shows %d audit events, store has %d", len(env.Events), len(events))
		}
		for i := 1; i < len(env.Events); i++ {
			if env.Events[i].Prev != env.Events[i-1].Hash {
				t.Fatalf("API audit event %d does not chain to %d", i, i-1)
			}
		}

		// Everyone gets the finished documents.
		for _, who := range []mail.Address{sender, signer1, signer2} {
			got := a.mailTo(mail.KindAllCompleted, who.Email)
			if len(got) != 1 {
				t.Fatalf("%d completion emails to %s, want 1", len(got), who.Email)
			}
			if len(got[0].Attachments) != 2 || !bytes.Equal(got[0].Attachments[0].Data, signed) || !bytes.Equal(got[0].Attachments[1].Data, cert) {
				t.Errorf("completion email to %s: %d attachments, not the finished files", who.Email, len(got[0].Attachments))
			}
		}
		if n := len(a.mailTo(mail.KindSignerCompleted, signer2.Email)); n != 1 {
			t.Errorf("%d signer_completed emails to the last signer, want 1", n)
		}

		// A finished signing link is dead.
		last := linkToken(t, a.mailTo(mail.KindSigningRequest, signer2.Email)[0])
		if res, _ := f.browser().do("GET", "/sign/"+last, "", nil); res.Header.Get("Location") != "/sign?error=link_invalid" {
			t.Fatalf("a used link still opens (→ %q)", res.Header.Get("Location"))
		}
		f.secrets = append(f.secrets, a.cookie("visisign-session"), a.cookie("__Host-visisign-session"))
		f.checkLogs()
	})
}

// checkPDFs runs qpdf --check on the signed PDF, and pdftotext on both to find each signer
// and the stamped text, when installed.
func checkPDFs(t *testing.T, signed, cert []byte, signers []mail.Address, stamped ...string) {
	t.Helper()
	dir := t.TempDir()
	sp, cp := filepath.Join(dir, "signed.pdf"), filepath.Join(dir, "certificate.pdf")
	if err := os.WriteFile(sp, signed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cp, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	if qpdf, err := exec.LookPath("qpdf"); err != nil {
		t.Log("qpdf not installed: skipping qpdf --check")
	} else if out, err := exec.Command(qpdf, "--check", sp).CombinedOutput(); err != nil {
		t.Errorf("qpdf --check signed.pdf: %v\n%s", err, out)
	}
	if pdftotext, err := exec.LookPath("pdftotext"); err != nil {
		t.Log("pdftotext not installed: skipping the certificate text check")
	} else {
		out, err := exec.Command(pdftotext, "-layout", cp, "-").CombinedOutput()
		if err != nil {
			t.Fatalf("pdftotext certificate.pdf: %v\n%s", err, out)
		}
		text := string(out)
		want := []string{sha(signed)[:16]}
		for _, s := range signers {
			want = append(want, s.Name, s.Email)
		}
		for _, want := range want {
			if !strings.Contains(text, want) {
				t.Errorf("certificate does not show %q:\n%s", want, text)
			}
		}
		out, err = exec.Command(pdftotext, sp, "-").CombinedOutput()
		if err != nil {
			t.Fatalf("pdftotext signed.pdf: %v\n%s", err, out)
		}
		for _, want := range append([]string{"Services Agreement, page 2"}, stamped...) {
			if !strings.Contains(string(out), want) {
				t.Errorf("signed PDF text lacks %q:\n%s", want, out)
			}
		}
	}
}

// TestDeclineFlow: the second signer declines. The envelope is declined, the sender is told,
// nothing is finalized and the links stop working.
func TestDeclineFlow(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		a := newAppOn(t, db)
		f := sendTwoSigners(t, a, nil)
		f.sign(f.open(signer1), signer1)
		a.drain()
		b2 := f.open(signer2)
		b2.json("POST", "/api/sign/decline", map[string]string{"reason": ""}, 400, nil)
		var out struct{ Session signingSession }
		b2.json("POST", "/api/sign/decline", map[string]string{"reason": "The fee is wrong."}, 200, &out)
		if out.Session.Status != "declined" {
			t.Fatalf("decline answered %+v", out.Session)
		}
		a.drain()

		env := a.envelope(f.id)
		if env.Status != "declined" {
			t.Fatalf("envelope status %q, want declined", env.Status)
		}
		got := a.mailTo(mail.KindDeclined, sender.Email)
		if len(got) != 1 || !strings.Contains(got[0].Text, "The fee is wrong.") {
			t.Fatalf("sender got %d decline emails", len(got))
		}
		var n int
		if err := db.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM jobs WHERE kind='envelope.finalize'").Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("%d finalize jobs for a declined envelope", n)
		}
		if len(a.mailTo(mail.KindAllCompleted, sender.Email)) != 0 {
			t.Fatal("completion email for a declined envelope")
		}
		res, _ := a.do("GET", "/api/envelopes/"+f.id+"/signed.pdf", "", nil)
		if res.StatusCode != 404 {
			t.Fatalf("signed.pdf of a declined envelope = %d", res.StatusCode)
		}
		b2.signingSession(401)
		b2.json("POST", "/api/sign/complete", map[string]any{"fields": []any{}}, 401, nil)
		events, err := audit.NewSQLStore(db).List(context.Background(), strings.TrimPrefix(f.id, "sr_"))
		if err != nil {
			t.Fatal(err)
		}
		if err := audit.Verify(events); err != nil {
			t.Fatal(err)
		}
		if events[len(events)-1].Action != audit.ActionSignerDeclined {
			t.Fatalf("last audit event %s", events[len(events)-1].Action)
		}
		f.checkLogs()
	})
}

// TestVoidWhileWaiting: the sender voids while the first signer has the link open. Their
// session and link stop working and they are told; the second signer never hears of it.
func TestVoidWhileWaiting(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		a := newAppOn(t, db)
		f := sendTwoSigners(t, a, nil)
		token := linkToken(t, a.mailTo(mail.KindSigningRequest, signer1.Email)[0])
		b1 := f.open(signer1)
		b1.signingSession(200)

		a.json("POST", "/api/envelopes/"+f.id+"/void", map[string]string{"reason": "Wrong version."}, 200, nil)
		a.drain()
		if env := a.envelope(f.id); env.Status != "voided" {
			t.Fatalf("status %q, want voided", env.Status)
		}
		b1.signingSession(401)
		b1.json("POST", "/api/sign/consent", map[string]bool{"accepted": true}, 401, nil)
		res, _ := f.browser().do("GET", "/sign/"+token, "", nil)
		if res.StatusCode != 303 || res.Header.Get("Location") != "/sign?error=link_invalid" {
			t.Fatalf("voided link = %d → %q", res.StatusCode, res.Header.Get("Location"))
		}
		if n := len(a.mailTo(mail.KindVoided, signer1.Email)); n != 1 {
			t.Fatalf("%d void notices to the first signer, want 1", n)
		}
		if n := len(a.mailTo(mail.KindVoided, signer2.Email)) + len(a.mailTo(mail.KindSigningRequest, signer2.Email)); n != 0 {
			t.Fatalf("the never-notified second signer got %d emails", n)
		}
		// The sender cannot re-issue links on a voided envelope.
		a.json("POST", "/api/envelopes/"+f.id+"/remind", nil, 409, nil)
		f.checkLogs()
	})
}

// TestReminderTick: a reminder is due one day after the link was issued. The signing package
// has no injectable clock reachable from here (its clock is unexported and store.Now is
// time.Now), so the test moves the issue time back a day and runs the real tick job.
func TestReminderTick(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		a := newAppOn(t, db)
		f := sendTwoSigners(t, a, map[string]any{"reminder_interval_days": 1, "reminder_max": 1})
		ctx := context.Background()
		first := linkToken(t, a.mailTo(mail.KindSigningRequest, signer1.Email)[0])
		f.secrets = append(f.secrets, first)

		tick := func() {
			t.Helper()
			// Free the schedule so Start queues a tick due now, as a restart would.
			if _, err := db.ExecContext(ctx, "UPDATE jobs SET done_at=? WHERE kind='signing.tick' AND done_at IS NULL", store.Now()); err != nil {
				t.Fatal(err)
			}
			if err := a.signer.Start(ctx); err != nil {
				t.Fatal(err)
			}
			a.drain()
		}

		// Not due yet.
		tick()
		if n := len(a.mailTo(mail.KindReminder, signer1.Email)); n != 0 {
			t.Fatalf("reminder sent early (%d)", n)
		}
		// A day later.
		if _, err := db.ExecContext(ctx, "UPDATE signers SET link_issued_at=? WHERE email=?", store.Now().Add(-25*time.Hour), signer1.Email); err != nil {
			t.Fatal(err)
		}
		tick()
		got := a.mailTo(mail.KindReminder, signer1.Email)
		if len(got) != 1 {
			t.Fatalf("%d reminders, want 1", len(got))
		}
		if len(a.mailTo(mail.KindReminder, signer2.Email)) != 0 {
			t.Fatal("reminder to the signer whose turn it is not")
		}
		// The reminder carries a fresh link; the old one is revoked.
		res, _ := f.browser().do("GET", "/sign/"+first, "", nil)
		if res.Header.Get("Location") != "/sign?error=link_invalid" {
			t.Fatalf("the superseded link still works (→ %q)", res.Header.Get("Location"))
		}
		second := linkToken(t, got[0])
		f.secrets = append(f.secrets, second)
		b := f.browser()
		f.secrets = append(f.secrets, b.openLink(second))
		b.signingSession(200)

		// The sender's reminder button sends one now, whatever the schedule.
		var sent struct{ Sent int }
		a.json("POST", "/api/envelopes/"+f.id+"/remind", map[string]string{}, 200, &sent)
		if sent.Sent != 1 {
			t.Fatalf("remind answered %+v", sent)
		}
		a.drain()
		got = a.mailTo(mail.KindReminder, signer1.Email)
		if len(got) != 2 {
			t.Fatalf("%d reminders after the sender's, want 2", len(got))
		}
		f.secrets = append(f.secrets, linkToken(t, got[1]))
		if _, err := db.ExecContext(ctx, "UPDATE signers SET reminder_count=1 WHERE email=?", signer1.Email); err != nil {
			t.Fatal(err)
		}

		// reminder_max caps it.
		if _, err := db.ExecContext(ctx, "UPDATE signers SET link_issued_at=? WHERE email=?", store.Now().Add(-49*time.Hour), signer1.Email); err != nil {
			t.Fatal(err)
		}
		tick()
		if n := len(a.mailTo(mail.KindReminder, signer1.Email)); n != 2 {
			t.Fatalf("%d reminders after reminder_max=1", n)
		}
		f.checkLogs()
	})
}

// TestAccessCode: with an access code the signer sees nothing and can do nothing until they
// enter it.
func TestAccessCode(t *testing.T) {
	a := newApp(t)
	setup := a.setupToken()
	a.json("POST", "/api/auth/setup", map[string]string{"token": setup, "name": sender.Name, "email": sender.Email}, 200, nil)
	f := &flow{app: a, original: twoPagePDF(t), secrets: []string{setup}}
	var env struct{ Envelope envelopeView }
	// The web app creates the envelope straight from the uploaded file.
	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	part, _ := mw.CreateFormFile("file", "Services Agreement.pdf")
	part.Write(f.original)
	mw.Close()
	res, data := a.do("POST", "/api/envelopes", mw.FormDataContentType(), form.Bytes())
	if res.StatusCode != 201 {
		t.Fatalf("create from upload = %d: %s", res.StatusCode, data)
	}
	if err := json.Unmarshal(data, &env); err != nil {
		t.Fatal(err)
	}
	f.id = env.Envelope.ID
	a.json("PATCH", "/api/envelopes/"+f.id, map[string]any{
		"signers": []map[string]any{{"id": "s1", "name": signer1.Name, "email": signer1.Email, "order": 1}},
		"fields": []map[string]any{
			{"id": "sig", "signer_id": "s1", "type": "signature", "page": 2, "x": 0.1, "y": 0.5, "width": 0.3, "height": 0.08, "required": true},
		},
	}, 200, nil)
	a.json("POST", "/api/envelopes/"+f.id+"/send", map[string]any{"message": "", "access_code": "4821", "expires_in_days": 7}, 200, nil)
	a.startQueue()
	a.drain()

	b := f.open(signer1)
	s := b.signingSession(200)
	if len(s.Fields) != 0 || s.PageCount != 0 {
		t.Fatalf("unverified signer sees %d fields, %d pages", len(s.Fields), s.PageCount)
	}
	if res, _ := b.do("GET", "/api/sign/document", "", nil); res.StatusCode != 403 {
		t.Fatalf("unverified document download = %d", res.StatusCode)
	}
	b.json("POST", "/api/sign/consent", map[string]bool{"accepted": true}, 403, nil)
	b.json("POST", "/api/sign/verify-access-code", map[string]string{"code": "0000"}, 403, nil)
	b.json("POST", "/api/sign/verify-access-code", map[string]string{"code": "4821"}, 200, nil)
	b.json("POST", "/api/sign/consent", map[string]bool{"accepted": true}, 200, nil)
	s = b.signingSession(200)
	if len(s.Fields) != 1 {
		t.Fatalf("verified signer sees %d fields", len(s.Fields))
	}
	b.json("POST", "/api/sign/complete", map[string]any{"fields": []map[string]any{
		{"id": s.Fields[0].ID, "value": "", "signature_data_url": signaturePNG(t)},
	}}, 200, nil)
	a.drain()
	if got := a.envelope(f.id).Status; got != "completed" {
		t.Fatalf("status %q", got)
	}
	f.checkLogs()
}

// TestSenderSignsFirst: the sender adds themself as the first signer and signs in the editor
// (self-sign) before sending; the other signer then signs by link and the envelope finishes.
// A draft the sender alone signs is finished as soon as it is sent.
func TestSenderSignsFirst(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		a := newAppOn(t, db)
		setup := a.setupToken()
		a.json("POST", "/api/auth/setup", map[string]string{"token": setup, "name": sender.Name, "email": sender.Email}, 200, nil)
		f := &flow{app: a, original: twoPagePDF(t), secrets: []string{setup}}
		a.startQueue()
		draft := func(others bool) string {
			var form bytes.Buffer
			mw := multipart.NewWriter(&form)
			part, _ := mw.CreateFormFile("file", "Services Agreement.pdf")
			part.Write(f.original)
			mw.Close()
			res, data := a.do("POST", "/api/envelopes", mw.FormDataContentType(), form.Bytes())
			if res.StatusCode != 201 {
				t.Fatalf("create = %d: %s", res.StatusCode, data)
			}
			var env struct{ Envelope envelopeView }
			json.Unmarshal(data, &env)
			signers := []map[string]any{{"id": "me", "name": sender.Name, "email": sender.Email, "order": 1, "is_me": true}}
			fields := []map[string]any{{"id": "me-sig", "signer_id": "me", "type": "signature", "page": 2, "x": 0.1, "y": 0.2, "width": 0.3, "height": 0.08, "required": true}}
			if others {
				signers = append(signers, map[string]any{"id": "s1", "name": signer1.Name, "email": signer1.Email, "order": 2})
				fields = append(fields, map[string]any{"id": "s1-sig", "signer_id": "s1", "type": "signature", "page": 2, "x": 0.1, "y": 0.6, "width": 0.3, "height": 0.08, "required": true})
			}
			a.json("PATCH", "/api/envelopes/"+env.Envelope.ID, map[string]any{"signing_order": "sequential", "signers": signers, "fields": fields}, 200, nil)
			a.json("POST", "/api/envelopes/"+env.Envelope.ID+"/self-sign", map[string]any{
				"consent_text": "I agree to sign electronically.",
				"fields":       []map[string]any{{"id": "me-sig", "value": "", "signature_data_url": signaturePNG(t)}},
			}, 200, nil)
			a.json("POST", "/api/envelopes/"+env.Envelope.ID+"/send", map[string]any{"message": ""}, 200, nil)
			a.drain()
			return env.Envelope.ID
		}

		alone := draft(false)
		if got := a.envelope(alone).Status; got != "completed" {
			t.Fatalf("a draft only the sender signed is %q after send, want completed", got)
		}
		if len(a.mailTo(mail.KindSigningRequest, sender.Email)) != 0 {
			t.Fatal("the sender was asked to sign what they had signed")
		}

		f.id = draft(true)
		if got := a.envelope(f.id).Status; got != "waiting" {
			t.Fatalf("status %q", got)
		}
		b := f.open(signer1)
		s := b.signingSession(200)
		if len(s.ReadonlyFields) != 1 || len(s.Fields) != 1 {
			t.Fatalf("signer sees %d own and %d of the sender's fields", len(s.Fields), len(s.ReadonlyFields))
		}
		b.json("POST", "/api/sign/consent", map[string]bool{"accepted": true}, 200, nil)
		b.json("POST", "/api/sign/complete", map[string]any{"fields": []map[string]any{
			{"id": s.Fields[0].ID, "value": "", "signature_data_url": signaturePNG(t)},
		}}, 200, nil)
		a.drain()
		if got := a.envelope(f.id).Status; got != "completed" {
			t.Fatalf("status %q, want completed", got)
		}
		res, signed := a.do("GET", "/api/envelopes/"+f.id+"/signed.pdf", "", nil)
		if res.StatusCode != 200 || !bytes.HasPrefix(signed, f.original) {
			t.Fatalf("signed.pdf = %d", res.StatusCode)
		}
		events, err := audit.NewSQLStore(db).List(context.Background(), strings.TrimPrefix(f.id, "sr_"))
		if err != nil {
			t.Fatal(err)
		}
		if err := audit.Verify(events); err != nil {
			t.Fatal(err)
		}
		f.checkLogs()
	})
}

// TestExpiry: an envelope past its expiry is marked expired by the tick, the sender is told,
// and the link stops working.
func TestExpiry(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		a := newAppOn(t, db)
		f := sendTwoSigners(t, a, nil)
		token := linkToken(t, a.mailTo(mail.KindSigningRequest, signer1.Email)[0])
		f.secrets = append(f.secrets, token)
		ctx := context.Background()
		past := store.Now().Add(-time.Minute)
		if _, err := db.ExecContext(ctx, "UPDATE envelopes SET expires_at=? WHERE id=?", past, strings.TrimPrefix(f.id, "sr_")); err != nil {
			t.Fatal(err)
		}
		if res, _ := f.browser().do("GET", "/sign/"+token, "", nil); res.Header.Get("Location") != "/sign?error=link_invalid" {
			t.Fatalf("expired link → %q", res.Header.Get("Location"))
		}
		if err := a.signer.Start(ctx); err != nil {
			t.Fatal(err)
		}
		a.drain()
		if got := a.envelope(f.id).Status; got != "expired" {
			t.Fatalf("status %q, want expired", got)
		}
		if n := len(a.mailTo(mail.KindExpired, sender.Email)); n != 1 {
			t.Fatalf("%d expiry emails to the sender", n)
		}
		f.checkLogs()
	})
}

// The web app's document page downloads the finished files from
// /api/envelopes/{id}/document?variant=signed|certificate (web/src/api/client.ts
// getEnvelopePdf); the server serves them only at /api/envelopes/{id}/signed.pdf and
// certificate.pdf, and the variant URL answers 404.
func TestKnownBugWebDownloadsFinishedFiles(t *testing.T) {
	knownBug(t, "web app requests ?variant=signed|certificate, which the server answers with 404")
	a := newApp(t)
	f := sendTwoSigners(t, a, nil)
	f.sign(f.open(signer1), signer1)
	a.drain()
	f.sign(f.open(signer2), signer2)
	a.drain()
	for _, v := range []string{"signed", "certificate"} {
		res, _ := a.do("GET", "/api/envelopes/"+f.id+"/document?variant="+v, "", nil)
		if res.StatusCode != 200 {
			t.Errorf("GET document?variant=%s = %d", v, res.StatusCode)
		}
	}
}

// The envelope API declares signed_document_sha256 and certificate_sha256 (and the web app
// shows the first), but never fills them in.
func TestKnownBugEnvelopeReportsFinishedHashes(t *testing.T) {
	knownBug(t, "GET /api/envelopes/{id} leaves signed_document_sha256 and certificate_sha256 null")
	a := newApp(t)
	f := sendTwoSigners(t, a, nil)
	f.sign(f.open(signer1), signer1)
	a.drain()
	f.sign(f.open(signer2), signer2)
	a.drain()
	_, signed := a.do("GET", "/api/envelopes/"+f.id+"/signed.pdf", "", nil)
	_, cert := a.do("GET", "/api/envelopes/"+f.id+"/certificate.pdf", "", nil)
	env := a.envelope(f.id)
	if env.SignedSHA == nil || *env.SignedSHA != sha(signed) {
		t.Errorf("signed_document_sha256 = %v, want %s", env.SignedSHA, sha(signed))
	}
	if env.CertificateSHA == nil || *env.CertificateSHA != sha(cert) {
		t.Errorf("certificate_sha256 = %v, want %s", env.CertificateSHA, sha(cert))
	}
}

// TestTemplateSend: a template with two roles is used twice; each envelope is sent at once and
// signed through to completion.
func TestTemplateSend(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		a := newAppOn(t, db)
		setup := a.setupToken()
		a.json("POST", "/api/auth/setup", map[string]string{"token": setup, "name": sender.Name, "email": sender.Email}, 200, nil)
		f := &flow{app: a, original: twoPagePDF(t), secrets: []string{setup}}
		var form bytes.Buffer
		mw := multipart.NewWriter(&form)
		part, _ := mw.CreateFormFile("file", "Services Agreement.pdf")
		part.Write(f.original)
		mw.Close()
		res, data := a.do("POST", "/api/documents", mw.FormDataContentType(), form.Bytes())
		if res.StatusCode != 201 {
			t.Fatalf("upload = %d: %s", res.StatusCode, data)
		}
		var doc struct{ Document struct{ ID string } }
		json.Unmarshal(data, &doc)

		var tmpl struct{ Template struct{ ID string } }
		a.json("POST", "/api/templates", map[string]any{
			"name": "Services Agreement", "document_id": doc.Document.ID, "signing_order": "sequential",
			"roles": []map[string]any{{"id": "client", "name": "Client", "order": 1}, {"id": "provider", "name": "Provider", "order": 2}},
			"fields": []map[string]any{
				{"role_id": "client", "type": "signature", "page": 2, "x": 0.1, "y": 0.2, "width": 0.3, "height": 0.08, "required": true},
				{"role_id": "client", "type": "date", "page": 2, "x": 0.5, "y": 0.2, "width": 0.2, "height": 0.04, "required": true},
				{"role_id": "provider", "type": "signature", "page": 2, "x": 0.1, "y": 0.6, "width": 0.3, "height": 0.08, "required": true},
			},
		}, 201, &tmpl)

		a.startQueue()
		for round := range 2 {
			var env struct{ Envelope envelopeView }
			a.json("POST", "/api/templates/"+tmpl.Template.ID+"/envelopes", map[string]any{
				"send": true, "expires_in_days": 7,
				"roles": []map[string]string{
					{"role": "Client", "name": signer1.Name, "email": signer1.Email},
					{"role": "Provider", "name": signer2.Name, "email": signer2.Email},
				},
			}, 201, &env)
			if env.Envelope.Status != "waiting" {
				t.Fatalf("round %d: status %q", round, env.Envelope.Status)
			}
			f.id = env.Envelope.ID
			a.drain()
			for _, who := range []mail.Address{signer1, signer2} {
				if n := len(a.mailTo(mail.KindSigningRequest, who.Email)); n != round+1 {
					t.Fatalf("round %d: %d signing requests to %s", round, n, who.Email)
				}
				b := f.open(who)
				s := b.signingSession(200)
				b.json("POST", "/api/sign/consent", map[string]bool{"accepted": true}, 200, nil)
				var values []map[string]any
				for _, fl := range s.Fields {
					v := map[string]any{"id": fl.ID, "value": "2026-12-13"}
					if fl.Type == "signature" {
						v = map[string]any{"id": fl.ID, "value": "", "signature_data_url": signaturePNG(t)}
					}
					values = append(values, v)
				}
				b.json("POST", "/api/sign/complete", map[string]any{"fields": values}, 200, nil)
				a.drain()
			}
			if got := a.envelope(f.id).Status; got != "completed" {
				t.Fatalf("round %d: status %q", round, got)
			}
		}
		f.checkLogs()
	})
}

// TestParallelSignersAtOnce: in parallel order both signers are asked at once and complete at
// the same moment; the envelope is finalized exactly once.
func TestParallelSignersAtOnce(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		a := newAppOn(t, db)
		f := sendTwoSigners(t, a, map[string]any{"signing_order": "parallel"})
		b1, b2 := f.open(signer1), f.open(signer2)
		values := func(b *app, who mail.Address) []map[string]any {
			s := b.signingSession(200)
			b.json("POST", "/api/sign/consent", map[string]bool{"accepted": true}, 200, nil)
			var out []map[string]any
			for _, fl := range s.Fields {
				v := map[string]any{"id": fl.ID}
				switch fl.Type {
				case "signature":
					v["value"], v["signature_data_url"] = "", signaturePNG(t)
				case "initials":
					v["value"] = initials(who.Name)
				case "date":
					v["value"] = "2026-12-13"
				case "text":
					v["value"] = who.Name
				case "checkbox":
					v["value"] = "true"
				}
				out = append(out, v)
			}
			return out
		}
		v1, v2 := values(b1, signer1), values(b2, signer2)
		errs := make(chan string, 2)
		for _, x := range []struct {
			b *app
			v []map[string]any
		}{{b1, v1}, {b2, v2}} {
			go func() {
				body, _ := json.Marshal(map[string]any{"fields": x.v})
				req, _ := http.NewRequest("POST", a.base+"/api/sign/complete", bytes.NewReader(body))
				req.Header.Set("Origin", a.base)
				req.Header.Set("Content-Type", "application/json")
				res, err := x.b.client.Do(req)
				if err != nil {
					errs <- err.Error()
					return
				}
				res.Body.Close()
				if res.StatusCode != 200 {
					errs <- res.Status
					return
				}
				errs <- ""
			}()
		}
		for range 2 {
			if e := <-errs; e != "" {
				t.Fatalf("concurrent complete: %s", e)
			}
		}
		a.drain()
		if got := a.envelope(f.id).Status; got != "completed" {
			t.Fatalf("status %q", got)
		}
		var n int
		if err := db.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM finished_files WHERE envelope_id=?", strings.TrimPrefix(f.id, "sr_")).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 2 {
			t.Fatalf("%d finished files", n)
		}
		for _, who := range []mail.Address{sender, signer1, signer2} {
			if got := len(a.mailTo(mail.KindAllCompleted, who.Email)); got != 1 {
				t.Errorf("%d completion emails to %s", got, who.Email)
			}
		}
		_, signed := a.do("GET", "/api/envelopes/"+f.id+"/signed.pdf", "", nil)
		_, cert := a.do("GET", "/api/envelopes/"+f.id+"/certificate.pdf", "", nil)
		checkPDFs(t, signed, cert, []mail.Address{signer1, signer2}, signer1.Name, signer2.Name)
		f.checkLogs()
	})
}

// Every completion email carries "Download signed PDF" and "Download completion certificate"
// links (finalize/notify.go) to /api/envelopes/{id}/signed.pdf and certificate.pdf. Those need
// a user session of the sender's organisation, so for a signer, who has no account, the links
// answer 401. When the files exceed the attachment limit the links are all a signer gets.
func TestKnownBugCompletionLinksWorkForSigners(t *testing.T) {
	knownBug(t, "completion emails give signers download links that need a sender's session")
	a := newApp(t)
	f := sendTwoSigners(t, a, nil)
	f.sign(f.open(signer1), signer1)
	a.drain()
	f.sign(f.open(signer2), signer2)
	a.drain()
	links := regexp.MustCompile(`https?://\S+\.pdf`)
	for _, who := range []mail.Address{signer1, signer2} {
		got := a.mailTo(mail.KindAllCompleted, who.Email)
		if len(got) != 1 {
			t.Fatalf("%d completion emails to %s", len(got), who.Email)
		}
		for _, link := range links.FindAllString(got[0].Text, -1) {
			path := strings.TrimPrefix(link, a.base)
			if res, _ := f.browser().do("GET", path, "", nil, "Origin", ""); res.StatusCode != 200 {
				t.Errorf("%s's completion email links %s, which answers %d", who.Email, path, res.StatusCode)
			}
		}
	}
}

// TestEveryFieldKindFinalizes: what the signing API accepts, finalize must stamp. One signer
// fills every field type the editor offers, with a JPEG signature, drawn (image) initials,
// an optional checkbox left unticked and an optional text left empty.
func TestEveryFieldKindFinalizes(t *testing.T) {
	b := newApp(t)
	setup := b.setupToken()
	b.json("POST", "/api/auth/setup", map[string]string{"token": setup, "name": sender.Name, "email": sender.Email}, 200, nil)
	g := &flow{app: b, original: twoPagePDF(t), secrets: []string{setup}}
	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	part, _ := mw.CreateFormFile("file", "Services Agreement.pdf")
	part.Write(g.original)
	mw.Close()
	res, data := b.do("POST", "/api/envelopes", mw.FormDataContentType(), form.Bytes())
	if res.StatusCode != 201 {
		t.Fatalf("create = %d: %s", res.StatusCode, data)
	}
	var env struct{ Envelope envelopeView }
	json.Unmarshal(data, &env)
	g.id = env.Envelope.ID
	type fl = map[string]any
	field := func(id, typ string, y float64, required bool) fl {
		return fl{"id": id, "signer_id": "s1", "type": typ, "page": 1, "x": 0.1, "y": y, "width": 0.3, "height": 0.05, "required": required, "label": id}
	}
	b.json("PATCH", "/api/envelopes/"+g.id, map[string]any{
		"signers": []fl{{"id": "s1", "name": signer1.Name, "email": signer1.Email, "order": 1}},
		"fields": []fl{
			field("sig", "signature", 0.05, true), field("ini", "initials", 0.12, true),
			field("num", "number", 0.19, true), field("mail", "email", 0.26, true),
			field("tel", "phone", 0.33, true), field("date", "date", 0.40, true),
			field("opt-box", "checkbox", 0.47, false), field("opt-text", "text", 0.54, false),
			field("text", "text", 0.61, true), field("box", "checkbox", 0.68, true),
		},
	}, 200, nil)
	b.json("POST", "/api/envelopes/"+g.id+"/send", map[string]any{"message": ""}, 200, nil)
	b.startQueue()
	b.drain()
	br := g.open(signer1)
	s := br.signingSession(200)
	br.json("POST", "/api/sign/consent", map[string]bool{"accepted": true}, 200, nil)
	values := map[string]fl{
		"sig":      {"value": "Sam Signer", "signature_data_url": signatureJPEG(t)},
		"ini":      {"value": "SS", "signature_data_url": signaturePNG(t)},
		"num":      {"value": "1250.50"},
		"mail":     {"value": "sam@example.test"},
		"tel":      {"value": "+442071234567"},
		"date":     {"value": "2026-12-13"},
		"opt-box":  {"value": "false", "signature_data_url": nil},
		"opt-text": {"value": "", "signature_data_url": nil},
		"text":     {"value": "Zoë Ångström – naïve café"},
		"box":      {"value": "true", "signature_data_url": nil},
	}
	var subs []fl
	for _, x := range s.Fields {
		v := values[x.ID]
		v["id"] = x.ID
		subs = append(subs, v)
	}
	br.json("POST", "/api/sign/complete", map[string]any{"fields": subs}, 200, nil)
	b.drain()
	if got := b.envelope(g.id).Status; got != "completed" {
		t.Fatalf("status %q, want completed", got)
	}
	_, signed := b.do("GET", "/api/envelopes/"+g.id+"/signed.pdf", "", nil)
	_, cert := b.do("GET", "/api/envelopes/"+g.id+"/certificate.pdf", "", nil)
	checkPDFs(t, signed, cert, []mail.Address{signer1}, "1250.50", "sam@example.test", "+442071234567", "13 December 2026", "Zoë Ångström – naïve café")
	g.checkLogs()
}

func signatureJPEG(t *testing.T) string {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 200, 50))
	for x := range 200 {
		for y := range 50 {
			img.Set(x, y, color.White)
		}
		img.Set(x, 25+(x%20-10)/3, color.Black)
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, nil); err != nil {
		t.Fatal(err)
	}
	return "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
}

// TestEmailCode: with the emailed one-time code on, the signer must request and enter a code
// sent straight to their address before they see or sign anything.
func TestEmailCode(t *testing.T) {
	a := newApp(t)
	setup := a.setupToken()
	a.json("POST", "/api/auth/setup", map[string]string{"token": setup, "name": sender.Name, "email": sender.Email}, 200, nil)
	f := &flow{app: a, original: twoPagePDF(t), secrets: []string{setup}}
	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	part, _ := mw.CreateFormFile("file", "Services Agreement.pdf")
	part.Write(f.original)
	mw.Close()
	res, data := a.do("POST", "/api/envelopes", mw.FormDataContentType(), form.Bytes())
	if res.StatusCode != 201 {
		t.Fatalf("create = %d: %s", res.StatusCode, data)
	}
	var env struct{ Envelope envelopeView }
	json.Unmarshal(data, &env)
	f.id = env.Envelope.ID
	a.json("PATCH", "/api/envelopes/"+f.id, map[string]any{
		"signers": []map[string]any{{"id": "s1", "name": signer1.Name, "email": signer1.Email, "order": 1}},
		"fields":  []map[string]any{{"id": "sig", "signer_id": "s1", "type": "signature", "page": 1, "x": 0.1, "y": 0.5, "width": 0.3, "height": 0.08, "required": true}},
	}, 200, nil)
	a.json("PATCH", "/api/envelopes/"+f.id+"/signing-settings", map[string]bool{"email_code_required": true}, 200, nil)
	a.json("POST", "/api/envelopes/"+f.id+"/send", map[string]any{"message": ""}, 200, nil)
	a.startQueue()
	a.drain()

	b := f.open(signer1)
	b.json("POST", "/api/sign/consent", map[string]bool{"accepted": true}, 403, nil)
	b.json("POST", "/api/sign/email-code", nil, 200, nil)
	got := a.mailTo("signing_email_code", signer1.Email)
	if len(got) != 1 {
		t.Fatalf("%d code emails", len(got))
	}
	// (Six digits are not searched for in the logs: timestamps hold digits too.)
	code := regexp.MustCompile(`\b[0-9]{6}\b`).FindString(got[0].Text)
	b.json("POST", "/api/sign/email-code", map[string]string{"code": code}, 200, nil)
	b.json("POST", "/api/sign/consent", map[string]bool{"accepted": true}, 200, nil)
	s := b.signingSession(200)
	b.json("POST", "/api/sign/complete", map[string]any{"fields": []map[string]any{
		{"id": s.Fields[0].ID, "value": "", "signature_data_url": signaturePNG(t)},
	}}, 200, nil)
	a.drain()
	if got := a.envelope(f.id).Status; got != "completed" {
		t.Fatalf("status %q", got)
	}
	f.checkLogs()
}
