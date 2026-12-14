package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/store"
)

const testBase = "https://sign.example.com"

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type sentMail struct{ to, url string }

type fakeMailer struct {
	mu   sync.Mutex
	sent []sentMail
}

func (m *fakeMailer) SendSignInLink(_ context.Context, to, u string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, sentMail{to, u})
	return nil
}

func (m *fakeMailer) all() []sentMail {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]sentMail(nil), m.sent...)
}

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type harness struct {
	t      *testing.T
	db     *store.DB
	a      *Auth
	mux    *http.ServeMux
	clock  *testClock
	mailer *fakeMailer
	logs   *syncBuffer
	bodies []string // every response body, to check for leaked secrets
}

type harnessOpts struct {
	oidcClient *http.Client
	base       string
	noMailer   bool
	mutate     func(*config.Config)
}

func newHarness(t *testing.T, db *store.DB, o harnessOpts) *harness {
	t.Helper()
	cfg := config.Default()
	cfg.BaseURL = testBase
	if o.base != "" {
		cfg.BaseURL = o.base
	}
	if o.mutate != nil {
		o.mutate(&cfg)
	}
	h := &harness{
		t:     t,
		db:    db,
		clock: &testClock{t: time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)},
		logs:  &syncBuffer{},
	}
	opts := Options{
		OIDCHTTPClient: o.oidcClient,
		Logger:         slog.New(slog.NewJSONHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Now:            h.clock.Now,
	}
	if !o.noMailer {
		h.mailer = &fakeMailer{}
		opts.Mailer = h.mailer
	}
	a, err := New(context.Background(), &cfg, db, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	h.a = a
	h.mux = http.NewServeMux()
	a.Routes(h.mux)
	protected := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		act, _ := actor.From(r.Context())
		httpx.JSON(w, http.StatusOK, map[string]string{"user_id": act.UserID, "org_id": act.OrgID, "role": act.Role, "via": string(act.Via)})
	})
	h.mux.Handle("/api/protected", a.RequireSession(protected))
	h.mux.Handle("/app/protected", a.RequireSession(protected))
	return h
}

// browser is a client with a cookie jar that sends our Origin on unsafe requests.
type browser struct {
	h       *harness
	cookies map[string]*http.Cookie
	origin  string
}

func (h *harness) browser() *browser {
	return &browser{h: h, cookies: map[string]*http.Cookie{}, origin: h.a.origin}
}

func (b *browser) do(method, path string, body any, hdr ...string) *httptest.ResponseRecorder {
	b.h.t.Helper()
	var rd io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			rd = strings.NewReader(v)
		default:
			buf, _ := json.Marshal(v)
			rd = bytes.NewReader(buf)
		}
	}
	req := httptest.NewRequest(method, path, rd)
	req.RemoteAddr = "192.0.2.10:5555"
	if method != http.MethodGet && b.origin != "" {
		req.Header.Set("Origin", b.origin)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		if hdr[i+1] == "" {
			req.Header.Del(hdr[i])
		} else {
			req.Header.Set(hdr[i], hdr[i+1])
		}
	}
	for _, c := range b.cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	b.h.mux.ServeHTTP(rec, req)
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 || c.Value == "" {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c
		}
	}
	b.h.bodies = append(b.h.bodies, rec.Body.String())
	return rec
}

func (b *browser) session() string {
	if c := b.cookies[b.h.a.sessionCookieName()]; c != nil {
		return c.Value
	}
	return ""
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decoding %q: %v", rec.Body.String(), err)
	}
	return v
}

func wantStatus(t *testing.T, rec *httptest.ResponseRecorder, code int) {
	t.Helper()
	if rec.Code != code {
		t.Fatalf("status %d, want %d; body %s", rec.Code, code, rec.Body.String())
	}
}

func errCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var e struct {
		Error struct{ Code string } `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &e)
	return e.Error.Code
}

// tokenFrom extracts the token query parameter from a link.
func tokenFrom(t *testing.T, link string) string {
	t.Helper()
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	tok := u.Query().Get("token")
	if !validToken(tok) {
		t.Fatalf("no token in %q", link)
	}
	return tok
}

// pathOf returns the path and query of a link, for requests to the mux.
func pathOf(t *testing.T, link string) string {
	t.Helper()
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	return u.RequestURI()
}

// signedIn creates a user (owner of a new organisation unless org names an existing one) and
// returns a browser signed in as them.
func (h *harness) signedIn(email, name, org string) (*browser, UserInfo) {
	h.t.Helper()
	u, link, err := h.a.CreateUser(context.Background(), email, name, org)
	if err != nil {
		h.t.Fatal(err)
	}
	b := h.browser()
	rec := b.do("GET", pathOf(h.t, link), nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" || b.session() == "" {
		h.t.Fatalf("sign-in link: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	return b, u
}

// assertNoLeak fails if any secret appears in the logs or in any response body.
func (h *harness) assertNoLeak(secrets ...string) {
	h.t.Helper()
	logs := h.logs.String()
	for _, s := range secrets {
		if s == "" {
			continue
		}
		if strings.Contains(logs, s) {
			h.t.Errorf("secret %.6s… appears in logs", s)
		}
		for _, b := range h.bodies {
			if strings.Contains(b, s) {
				h.t.Errorf("secret %.6s… appears in a response body", s)
			}
		}
	}
}
