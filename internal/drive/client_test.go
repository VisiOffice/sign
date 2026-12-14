package drive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/config"
)

const (
	testID     = "app&user"
	testSecret = "secret+/pass"
	testSub    = "sender &+/?"
	testIssuer = "https://accounts.example"
)

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

type storedFile struct {
	meta File
	sub  string
	body []byte
}

type fakeDrive struct {
	cfg   config.Drive
	http  *http.Client
	mu    sync.Mutex
	files map[string]storedFile
	puts  int
}

func newFake(t *testing.T) *fakeDrive {
	t.Helper()
	d := &fakeDrive{files: map[string]storedFile{}}
	s := httptest.NewServer(http.HandlerFunc(d.serve))
	t.Cleanup(s.Close)
	d.cfg = config.Drive{Enabled: true, URL: s.URL, ClientID: testID, ClientSecret: testSecret, Folder: "VisiSign"}
	d.http = s.Client()
	return d
}

func (d *fakeDrive) serve(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	fail := func(status int, code string) {
		w.WriteHeader(status)
		// Even a misconfigured proxy that echoes credentials must not leak them to VisiSign.
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": testID + " " + testSecret}})
	}
	id, pw, ok := r.BasicAuth()
	switch {
	case !ok || pw != testSecret:
		fail(401, "unauthorized")
		return
	case id != testID:
		fail(403, "forbidden")
		return
	}
	sub := r.URL.Query().Get("sub")
	switch sub {
	case "absent":
		fail(404, "no_account")
		return
	case "":
		fail(400, "missing_subject")
		return
	}
	if r.Method == http.MethodPut && r.URL.Path == "/api/apps/files" {
		d.puts++
		path := r.URL.Query().Get("path")
		body, err := io.ReadAll(r.Body)
		sum := digest(body)
		switch {
		case sub == "busy" && d.puts == 1:
			fail(503, "upstream_error")
		case err != nil || path == "" || r.Header.Get("Content-Type") != "application/pdf":
			fail(400, "invalid_request")
		case r.Header.Get("X-Content-SHA256") != sum:
			fail(422, "hash_mismatch")
		case len(body) > 4096:
			fail(413, "too_large")
		case sub == "full":
			fail(507, "quota_exceeded")
		default:
			for _, f := range d.files {
				if f.meta.Path == path && f.sub == sub {
					if f.meta.SHA256 != sum {
						fail(409, "exists")
					} else {
						_ = json.NewEncoder(w).Encode(f.meta)
					}
					return
				}
			}
			id := strconv.Itoa(len(d.files) + 1)
			f := File{ID: id, Path: path, SHA256: sum, Size: int64(len(body)), Locked: true, CreatedAt: time.Now().UTC()}
			d.files[id] = storedFile{f, sub, body}
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(f)
		}
		return
	}
	if r.Method == http.MethodGet {
		id, meta := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/api/apps/files/"), "/meta")
		if f, ok := d.files[id]; ok && f.sub == sub {
			if meta {
				_ = json.NewEncoder(w).Encode(f.meta)
			} else {
				w.Header().Set("X-Content-SHA256", f.meta.SHA256)
				_, _ = w.Write(f.body)
			}
			return
		}
	}
	fail(404, "not_found")
}

func mustOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestClientContract(t *testing.T) {
	d := newFake(t)
	c, err := NewClient(d.cfg, d.http)
	mustOK(t, err)
	ctx := t.Context()
	path := "VisiSign/合同 + & ? #.pdf"
	body := []byte("%PDF-1.7\n signed\n")
	f, err := c.Put(ctx, testSub, path, digest(body), body)
	mustOK(t, err)
	again, err := c.Put(ctx, testSub, path, digest(body), body)
	mustOK(t, err)
	meta, err := c.Meta(ctx, testSub, f.ID)
	mustOK(t, err)
	got, err := c.Get(ctx, testSub, f.ID)
	mustOK(t, err)
	if f.ID != again.ID || f.ID != meta.ID || !meta.Locked || meta.Path != path || !bytes.Equal(got, body) {
		t.Fatal("locked copy did not round-trip")
	}
	if _, err := c.Get(ctx, "other", f.ID); err == nil || err.Error() != "not_found" {
		t.Fatalf("other subject read = %v", err)
	}
	for _, tt := range []struct{ sub, body, sha, code string }{
		{testSub, "other", digest([]byte("other")), "exists"},
		{"absent", "", digest(nil), "no_account"},
		{testSub, "", "bogus", "hash_mismatch"},
		{"full", "", digest(nil), "quota_exceeded"},
		{testSub, strings.Repeat("a", 4097), digest(bytes.Repeat([]byte("a"), 4097)), "too_large"},
	} {
		_, err := c.Put(ctx, tt.sub, path, tt.sha, []byte(tt.body))
		if err == nil || err.Error() != tt.code {
			t.Errorf("PUT: got %v, want %s", err, tt.code)
		}
	}
	for _, tt := range []struct {
		id, pw config.Secret
		code   string
	}{{testID, "wrong", "unauthorized"}, {"wrong", testSecret, "forbidden"}} {
		cfg := d.cfg
		cfg.ClientID, cfg.ClientSecret = tt.id, tt.pw
		c, err := NewClient(cfg, d.http)
		mustOK(t, err)
		_, err = c.Meta(ctx, testSub, f.ID)
		if err == nil || err.Error() != tt.code {
			t.Fatalf("auth error = %v", err)
		}
	}
}

func TestClientRejectsUnverifiedResponsesAndRedirects(t *testing.T) {
	for _, tt := range []struct {
		name  string
		serve http.HandlerFunc
		call  func(context.Context, *Client) error
		code  string
	}{
		{"unlocked", func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(File{ID: "x", Path: "p", SHA256: digest(nil)})
		},
			func(ctx context.Context, c *Client) error {
				_, err := c.Put(ctx, testSub, "p", digest(nil), nil)
				return err
			}, "invalid_response"},
		{"corrupt", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Content-SHA256", digest(nil))
			_, _ = io.WriteString(w, "changed")
		},
			func(ctx context.Context, c *Client) error { _, err := c.Get(ctx, testSub, "x"); return err }, "hash_mismatch"},
		{"redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/unexpected", 307) },
			func(ctx context.Context, c *Client) error {
				_, err := c.Put(ctx, testSub, "p", digest(nil), nil)
				return err
			}, "http_307"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := httptest.NewServer(tt.serve)
			defer s.Close()
			c, err := NewClient(config.Drive{URL: s.URL, ClientID: testID, ClientSecret: testSecret, Folder: "VisiSign"}, s.Client())
			mustOK(t, err)
			if err := tt.call(t.Context(), c); err == nil || err.Error() != tt.code {
				t.Fatalf("got %v, want %s", err, tt.code)
			}
		})
	}
}
