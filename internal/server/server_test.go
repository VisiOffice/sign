package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-pdf/fpdf"

	"github.com/VisiOffice/sign/internal/apikey"
	"github.com/VisiOffice/sign/internal/auth"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/drive"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/finalize"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/orgs"
	"github.com/VisiOffice/sign/internal/publicapi"
	"github.com/VisiOffice/sign/internal/signing"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
	"github.com/VisiOffice/sign/internal/templates"
	"github.com/VisiOffice/sign/internal/web"
)

// syncBuffer collects log output written from several goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// lines returns every JSON log record.
func (s *syncBuffer) lines(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	sc := bufio.NewScanner(strings.NewReader(s.String()))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("log line is not JSON: %q", sc.Text())
		}
		out = append(out, m)
	}
	return out
}

// app is the real server, on SQLite in a temp dir, behind an httptest listener.
type app struct {
	t      *testing.T
	base   string
	db     *store.DB
	auth   *auth.Auth
	client *http.Client
	logs   *syncBuffer

	queue     *jobs.Queue
	mail      *mail.MemoryTransport
	signer    *signing.Service
	envelopes *envelope.Service
	clock     *clock // the signing flow's clock: link lifetimes, reminders, expiry
}

// clock is real time moved forward by what tests skip.
type clock struct {
	mu     sync.Mutex
	offset time.Duration
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return store.Now().Add(c.offset)
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.offset += d
}

func newApp(t *testing.T) *app {
	t.Helper()
	return newAppOn(t, storetest.SQLite(t))
}

func newAppOn(t *testing.T, db *store.DB) *app {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	base := "http://" + srv.Listener.Addr().String()

	cfg := config.Default()
	cfg.BaseURL = base
	cfg.Server.TrustedProxies = []string{"127.0.0.1/32"}

	logs := &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))

	disk, err := blob.NewDisk(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	files := blob.Tracked(disk, "disk", store.BlobRegistry{DB: db})
	queue := jobs.New(db, jobs.Options{Logger: logger, PollInterval: 10 * time.Millisecond, BaseBackoff: 50 * time.Millisecond})
	transport := mail.NewMemoryTransport()
	envelopes := envelope.New(db, files)
	clk := &clock{}
	signer, err := signing.New(db, files, base, transport, signing.Options{Now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	if err := signer.Register(queue); err != nil {
		t.Fatal(err)
	}
	finisher := finalize.New(db, disk, cfg)
	if err := finisher.Register(queue); err != nil {
		t.Fatal(err)
	}
	outbox := mail.NewOutbox(db, finisher.DeliveryTransport(signer.DeliveryTransport(transport)), mail.OutboxOptions{Blobs: files, Logger: logger})
	if err := RegisterMail(queue, db, outbox); err != nil {
		t.Fatal(err)
	}
	a, err := auth.New(context.Background(), &cfg, db, auth.Options{Logger: logger, Mailer: &LinkMailer{DB: db}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)

	index := fstest.MapFS{"index.html": {Data: []byte("<!doctype html><html><head><title>VisiSign</title></head></html>")}}
	spa := web.NewHandler(index)
	tmpl := templates.New(db, envelopes)
	api, err := publicapi.New(db, envelopes, tmpl, signer, finisher, publicapi.Options{BaseURL: base, Shell: index, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	if err := api.Webhooks().Register(queue); err != nil {
		t.Fatal(err)
	}
	h, err := New(Deps{
		Config: &cfg, DB: db, Queue: queue, Blobs: files, Logger: logger,
		Auth: a, Envelopes: envelopes, APIKeys: apikey.New(db), Web: spa,
		Signing: signer, Finalize: finisher, Templates: tmpl, Orgs: orgs.New(db), Drive: mustDrive(t, db, files, cfg),
		PublicAPI: api,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = h
	srv.Start()
	t.Cleanup(srv.Close)

	return &app{t: t, base: base, db: db, auth: a, client: newBrowserClient(t), logs: logs,
		queue: queue, mail: transport, signer: signer, envelopes: envelopes, clock: clk}
}

// newBrowserClient is a client with its own cookie jar that, like a browser, does not follow
// redirects for the caller and treats http://127.0.0.1 as a secure context (browsers send
// Secure and __Host- cookies to localhost over plain http; net/http/cookiejar does not).
func newBrowserClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Jar:           localhostSecureJar{jar},
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type localhostSecureJar struct{ http.CookieJar }

func (j localhostSecureJar) secure(u *url.URL) *url.URL {
	if u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost") {
		c := *u
		c.Scheme = "https"
		return &c
	}
	return u
}

func (j localhostSecureJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.CookieJar.SetCookies(j.secure(u), cookies)
}

func (j localhostSecureJar) Cookies(u *url.URL) []*http.Cookie {
	return j.CookieJar.Cookies(j.secure(u))
}

// browser returns a view of the same app with a fresh browser (its own cookies): a signer
// opening their link elsewhere.
func (a *app) browser() *app {
	b := *a
	b.client = newBrowserClient(a.t)
	return &b
}

// do sends a same-origin request (Origin set, as a browser does) and returns the response
// with its body read.
func (a *app) do(method, path, contentType string, body []byte, header ...string) (*http.Response, []byte) {
	a.t.Helper()
	req, err := http.NewRequest(method, a.base+path, bytes.NewReader(body))
	if err != nil {
		a.t.Fatal(err)
	}
	if body == nil {
		req.Body = http.NoBody
	}
	req.Header.Set("Origin", a.base)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for i := 0; i+1 < len(header); i += 2 {
		if header[i+1] == "" {
			req.Header.Del(header[i])
		} else {
			req.Header.Set(header[i], header[i+1])
		}
	}
	res, err := a.client.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		a.t.Fatal(err)
	}
	return res, data
}

// json sends v as JSON, checks the status and decodes the answer into out (if not nil).
func (a *app) json(method, path string, v any, want int, out any, header ...string) *http.Response {
	a.t.Helper()
	var body []byte
	if v != nil {
		var err error
		if body, err = json.Marshal(v); err != nil {
			a.t.Fatal(err)
		}
	}
	res, data := a.do(method, path, "application/json", body, header...)
	if res.StatusCode != want {
		a.t.Fatalf("%s %s = %d, want %d: %s", method, path, res.StatusCode, want, data)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			a.t.Fatalf("%s %s: decoding %q: %v", method, path, data, err)
		}
	}
	return res
}

func testPDF(t *testing.T) []byte {
	t.Helper()
	p := fpdf.New("P", "pt", "Letter", "")
	p.AddPage()
	p.SetFont("Helvetica", "", 12)
	p.Text(72, 72, "Agreement: sign below")
	var out bytes.Buffer
	if err := p.Output(&out); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// setupToken starts auth on the fresh install and reads the setup token from its log line.
func (a *app) setupToken() string {
	a.t.Helper()
	if err := a.auth.Start(context.Background()); err != nil {
		a.t.Fatal(err)
	}
	for _, l := range a.logs.lines(a.t) {
		if msg, _ := l["msg"].(string); strings.HasPrefix(msg, "first-run setup:") {
			u, err := url.Parse(l["url"].(string))
			if err != nil {
				a.t.Fatal(err)
			}
			return u.Query().Get("token")
		}
	}
	a.t.Fatalf("no setup link logged:\n%s", a.logs.String())
	return ""
}

func checkSecurityHeaders(t *testing.T, what string, h http.Header, referrer string) {
	t.Helper()
	want := map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        referrer,
	}
	for k, v := range want {
		if got := h.Get(k); got != v {
			t.Errorf("%s: %s = %q, want %q", what, k, got, v)
		}
	}
	if h.Get("Content-Security-Policy") == "" {
		t.Errorf("%s: no Content-Security-Policy", what)
	}
	if h.Get("X-Request-Id") == "" {
		t.Errorf("%s: no X-Request-Id", what)
	}
}

func checkError(t *testing.T, what string, data []byte, code string) {
	t.Helper()
	var e struct {
		Error struct{ Code, Message string }
	}
	if err := json.Unmarshal(data, &e); err != nil || e.Error.Code != code || e.Error.Message == "" {
		t.Fatalf("%s: body %s, want JSON error %q", what, data, code)
	}
}

// checkV1Error checks the public API's error shape: {"error":{"type","message"}}.
func checkV1Error(t *testing.T, what string, data []byte, kind string) {
	t.Helper()
	var e struct {
		Error struct{ Type, Message string }
	}
	if err := json.Unmarshal(data, &e); err != nil || e.Error.Type != kind || e.Error.Message == "" {
		t.Fatalf("%s: body %s, want v1 error %q", what, data, kind)
	}
}

// TestEndToEnd drives a fresh install the way the web app does: setup link, first user,
// session, upload, draft, signer and field, send.
func TestEndToEnd(t *testing.T) {
	storetest.Each(t, testEndToEnd)
}

func testEndToEnd(t *testing.T, db *store.DB) {
	a := newAppOn(t, db)
	token := a.setupToken()

	var opts struct {
		SetupRequired bool `json:"setup_required"`
	}
	a.json("GET", "/api/auth/options", nil, 200, &opts)
	if !opts.SetupRequired {
		t.Fatal("fresh install does not ask for setup")
	}

	// The browser opens the setup link; the SPA serves the page.
	res, _ := a.do("GET", "/setup?token="+token, "", nil)
	if res.StatusCode != 200 {
		t.Fatalf("GET /setup = %d", res.StatusCode)
	}
	checkSecurityHeaders(t, "/setup", res.Header, "no-referrer")

	// The app API needs a session.
	res, data := a.do("GET", "/api/envelopes", "", nil)
	if res.StatusCode != 401 {
		t.Fatalf("GET /api/envelopes without session = %d", res.StatusCode)
	}
	checkError(t, "no session", data, "unauthorized")
	checkSecurityHeaders(t, "/api/envelopes", res.Header, "strict-origin-when-cross-origin")
	if got := res.Header.Get("Content-Security-Policy"); got != apiCSP {
		t.Errorf("API CSP = %q", got)
	}

	var me struct {
		User struct {
			ID, Email, Role string
		}
		Organisation struct{ ID, Name string }
	}
	a.json("POST", "/api/auth/setup", map[string]string{
		"token": token, "name": "Ada Admin", "email": "ada@example.test", "org_name": "Example Ltd",
	}, 200, &me)
	if me.User.Role != "owner" || me.Organisation.ID == "" {
		t.Fatalf("setup answered %+v", me)
	}
	a.json("GET", "/api/auth/me", nil, 200, &me)
	if me.User.Email != "ada@example.test" || me.Organisation.Name != "Example Ltd" {
		t.Fatalf("me = %+v", me)
	}
	a.json("POST", "/api/auth/setup", map[string]string{"token": token, "name": "Eve", "email": "eve@example.test"}, 409, nil)

	// A state-changing request with the session but without proof of origin is refused.
	res, _ = a.do("POST", "/api/envelopes", "application/json", []byte(`{}`), "Origin", "")
	if res.StatusCode != 403 {
		t.Fatalf("cross-site POST = %d, want 403", res.StatusCode)
	}

	// Upload a PDF made here.
	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	part, err := mw.CreateFormFile("file", "Agreement.pdf")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(testPDF(t)); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	res, data = a.do("POST", "/api/documents", mw.FormDataContentType(), form.Bytes())
	if res.StatusCode != 201 {
		t.Fatalf("upload = %d: %s", res.StatusCode, data)
	}
	var doc struct {
		Document struct {
			ID        string
			PageCount int `json:"page_count"`
		}
	}
	if err := json.Unmarshal(data, &doc); err != nil || doc.Document.ID == "" || doc.Document.PageCount != 1 {
		t.Fatalf("upload answered %s", data)
	}

	type envResp struct {
		Envelope struct {
			ID, Status, Title string
			Signers           []struct{ ID, Email string }
			Fields            []struct {
				SignerID string `json:"signer_id"`
			}
		}
	}
	var env envResp
	a.json("POST", "/api/envelopes", map[string]string{"document_id": doc.Document.ID}, 201, &env)
	if env.Envelope.Status != "draft" || env.Envelope.Title != "Agreement" {
		t.Fatalf("draft = %+v", env.Envelope)
	}
	id := env.Envelope.ID

	a.json("PATCH", "/api/envelopes/"+id, map[string]any{
		"signers": []map[string]any{{"id": "s1", "name": "Sam Signer", "email": "sam@example.test", "order": 1, "is_me": false}},
		"fields": []map[string]any{{
			"id": "f1", "signer_id": "s1", "type": "signature", "page": 1,
			"x": 0.1, "y": 0.7, "width": 0.3, "height": 0.08, "required": true, "label": "Signature",
		}},
	}, 200, &env)
	if len(env.Envelope.Signers) != 1 || len(env.Envelope.Fields) != 1 || env.Envelope.Fields[0].SignerID != env.Envelope.Signers[0].ID {
		t.Fatalf("patched = %+v", env.Envelope)
	}

	a.json("POST", "/api/envelopes/"+id+"/send", map[string]any{"message": "Please sign", "expires_in_days": 14}, 200, &env)
	if env.Envelope.Status != "waiting" {
		t.Fatalf("sent envelope status %q", env.Envelope.Status)
	}

	var payload string
	err = a.db.QueryRowContext(context.Background(),
		"SELECT payload FROM jobs WHERE kind = ? AND done_at IS NULL", "envelope.notify_signers").Scan(&payload)
	if err != nil {
		t.Fatalf("envelope.notify_signers not queued: %v", err)
	}
	if !strings.Contains(payload, strings.TrimPrefix(id, "sr_")) {
		t.Fatalf("notify job payload %s does not name %s", payload, id)
	}

	var list struct {
		Envelopes []struct{ ID string }
		Counts    map[string]int
	}
	a.json("GET", "/api/envelopes?tab=waiting", nil, 200, &list)
	if len(list.Envelopes) != 1 || list.Envelopes[0].ID != id || list.Counts["waiting"] != 1 {
		t.Fatalf("list = %+v", list)
	}

	// The original is served to the signed-in sender.
	res, data = a.do("GET", "/api/envelopes/"+id+"/document", "", nil)
	if res.StatusCode != 200 || !bytes.HasPrefix(data, []byte("%PDF-")) {
		t.Fatalf("document download = %d", res.StatusCode)
	}

	// Unknown app API paths are JSON 404s, not the SPA.
	res, data = a.do("GET", "/api/nope", "", nil)
	if res.StatusCode != 404 {
		t.Fatalf("GET /api/nope = %d", res.StatusCode)
	}
	checkError(t, "/api/nope", data, "not_found")

	// Sign-out ends the session.
	a.json("POST", "/api/auth/logout", nil, 200, nil)
	res, _ = a.do("GET", "/api/envelopes", "", nil)
	if res.StatusCode != 401 {
		t.Fatalf("after sign-out GET /api/envelopes = %d", res.StatusCode)
	}

	// The setup token was logged once, by design (the operator needs it), and nowhere else.
	for _, l := range a.logs.lines(t) {
		if msg, _ := l["msg"].(string); strings.HasPrefix(msg, "first-run setup:") {
			continue
		}
		b, _ := json.Marshal(l)
		if strings.Contains(string(b), token) {
			t.Fatalf("setup token in log line %s", b)
		}
	}
}

// signIn runs setup and returns the organisation id.
func (a *app) signIn() string {
	a.t.Helper()
	var me struct{ Organisation struct{ ID string } }
	a.json("POST", "/api/auth/setup", map[string]string{"token": a.setupToken(), "name": "Ada", "email": "ada@example.test"}, 200, &me)
	return me.Organisation.ID
}

func TestPublicAPIKeys(t *testing.T) {
	a := newApp(t)
	a.signIn()

	var created struct {
		Key    string
		APIKey struct{ ID string } `json:"api_key"`
	}
	a.json("POST", "/api/api-keys", map[string]string{"name": "CI"}, 201, &created)
	if !strings.HasPrefix(created.Key, "vsk_") {
		t.Fatalf("key %q", created.Key)
	}

	// No key: 401 in the v1 error shape, even with a session cookie.
	res, data := a.do("GET", "/v1/signature_requests", "", nil)
	if res.StatusCode != 401 || res.Header.Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("GET /v1/signature_requests without key = %d", res.StatusCode)
	}
	checkV1Error(t, "no key", data, "unauthorized")
	checkSecurityHeaders(t, "/v1/signature_requests", res.Header, "strict-origin-when-cross-origin")

	var list struct {
		Requests   []any `json:"signature_requests"`
		Pagination struct {
			TotalCount int `json:"total_count"`
		}
	}
	a.json("GET", "/v1/signature_requests", nil, 200, &list, "Authorization", "Bearer "+created.Key)
	if list.Requests == nil || list.Pagination.TotalCount != 0 {
		t.Fatalf("v1 list for a new org: %+v", list)
	}
	res, data = a.do("GET", "/v1/nope", "", nil, "Authorization", "Bearer "+created.Key)
	if res.StatusCode != 404 {
		t.Fatalf("GET /v1/nope = %d", res.StatusCode)
	}
	checkV1Error(t, "/v1/nope", data, "not_found")

	// The embedded signing page is framable, through the whole middleware stack.
	res, data = a.do("GET", "/embed/sign/not-a-token", "", nil)
	if res.StatusCode != 200 || res.Header.Get("X-Frame-Options") != "" || res.Header.Get("Referrer-Policy") != "no-referrer" ||
		!strings.Contains(res.Header.Get("Content-Security-Policy"), "frame-ancestors 'self' https:") || !strings.Contains(string(data), "/embed/signing-invalid.js") {
		t.Fatalf("embed page = %d %v %s", res.StatusCode, res.Header, data)
	}
	// A key is not a session: the app API refuses it.
	req, err := http.NewRequest("GET", a.base+"/api/envelopes", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+created.Key)
	res, err = http.DefaultClient.Do(req) // no cookie jar: no session
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 401 {
		t.Fatalf("an API key on the app API = %d, want 401", res.StatusCode)
	}

	// MCP: the API key is required, and a session cookie is not enough.
	mcpInit := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
	res, _ = a.do("POST", "/mcp", "application/json", mcpInit, "Accept", "application/json, text/event-stream")
	if res.StatusCode != 401 {
		t.Fatalf("POST /mcp without key = %d", res.StatusCode)
	}
	res, data = a.do("POST", "/mcp", "application/json", mcpInit, "Accept", "application/json, text/event-stream", "Authorization", "Bearer "+created.Key)
	if res.StatusCode != 200 || !strings.Contains(string(data), "serverInfo") {
		t.Fatalf("POST /mcp with key = %d %s", res.StatusCode, data)
	}

	a.json("DELETE", "/api/api-keys/"+created.APIKey.ID, nil, 204, nil)
	res, data = a.do("GET", "/v1/signature_requests", "", nil, "Authorization", "Bearer "+created.Key)
	if res.StatusCode != 401 {
		t.Fatalf("revoked key = %d", res.StatusCode)
	}
	checkV1Error(t, "revoked key", data, "unauthorized")
	res, _ = a.do("POST", "/mcp", "application/json", mcpInit, "Accept", "application/json, text/event-stream", "Authorization", "Bearer "+created.Key)
	if res.StatusCode != 401 {
		t.Fatalf("revoked key on /mcp = %d", res.StatusCode)
	}
}

func TestAccessLogHidesTokens(t *testing.T) {
	a := newApp(t)
	const secret = "s3cr3tTokenValue0123456789abcdefghijklmnopq"
	for _, path := range []string{
		"/sign/" + secret + "?token=" + secret,
		"/embed/sign/" + secret + "?token=" + secret,
		"/auth/link?token=" + secret,
		"/auth/invite?token=" + secret,
		"/setup?token=" + secret,
	} {
		res, _ := a.do("GET", path, "", nil)
		if res.Header.Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("%s: Referrer-Policy %q", strings.SplitN(path, "?", 2)[0], res.Header.Get("Referrer-Policy"))
		}
	}
	out := a.logs.String()
	if strings.Contains(out, secret) {
		t.Fatalf("token in logs:\n%s", out)
	}
	routes := map[string]bool{}
	for _, l := range a.logs.lines(t) {
		if l["msg"] == "http request" {
			routes[l["route"].(string)] = true
			if l["request_id"] == "" || l["status"] == nil {
				t.Errorf("access log line without request id or status: %v", l)
			}
		}
	}
	for _, want := range []string{"/", "GET /auth/link", "GET /auth/invite"} {
		if !routes[want] {
			t.Errorf("no access log line for route %q; got %v", want, routes)
		}
	}
}

func TestEmailedSignInLinkIsQueued(t *testing.T) {
	a := newApp(t)
	a.signIn()
	a.json("POST", "/api/auth/logout", nil, 200, nil)
	a.json("POST", "/api/auth/email-link", map[string]string{"email": "ada@example.test"}, 200, nil)

	deadline := time.Now().Add(5 * time.Second)
	for {
		var n int
		err := a.db.QueryRowContext(context.Background(),
			`SELECT COUNT(*) FROM mail_outbox o JOIN jobs j ON j.kind = 'mail.send'
			 WHERE o.kind = ? AND o.to_addr = ?`, mail.KindSignInLink, "ada@example.test").Scan(&n)
		if err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("sign-in email not queued")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestUp(t *testing.T) {
	a := newApp(t)
	var up struct{ Status, Version string }
	res := a.json("GET", "/up", nil, 200, &up)
	if up.Status != "ok" || up.Version != Version {
		t.Fatalf("/up = %+v", up)
	}
	checkSecurityHeaders(t, "/up", res.Header, "strict-origin-when-cross-origin")
}

func TestNewRequiresDeps(t *testing.T) {
	if _, err := New(Deps{}); err == nil {
		t.Fatal("New accepted no dependencies")
	}
}

func mustDrive(t *testing.T, db *store.DB, files blob.Store, cfg config.Config) *drive.Service {
	t.Helper()
	d, err := drive.New(db, files, cfg, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	return d
}
