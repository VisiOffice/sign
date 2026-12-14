package publicapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/apikey"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/finalize"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/markdown"
	"github.com/VisiOffice/sign/internal/signing"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
	"github.com/VisiOffice/sign/internal/templates"
)

type fixture struct {
	t         *testing.T
	db        *store.DB
	base      string
	client    *http.Client
	mail      *mail.MemoryTransport
	api       *Service
	envelopes *envelope.Service
	keys      map[string]string // org -> bearer key
	keyIDs    map[string]string
}

const shellHTML = "<!doctype html><html><head><title>VisiSign</title></head><body></body></html>"

// setup builds the services as serve.go does, mounts /v1 behind apikey.RequireAPIKey, the
// embed routes on the root, and (for test setup only) the session APIs for keys and templates
// with a fake session per organisation chosen by the X-Test-Org header.
func setup(t *testing.T, db *store.DB) *fixture {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	base := "http://" + srv.Listener.Addr().String()
	disk, err := blob.NewDisk(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	files := blob.Tracked(disk, "disk", store.BlobRegistry{DB: db})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	queue := jobs.New(db, jobs.Options{Logger: logger, PollInterval: 10 * time.Millisecond, BaseBackoff: 50 * time.Millisecond})
	transport := mail.NewMemoryTransport()
	envelopes := envelope.New(db, files)
	signer, err := signing.New(db, files, base, transport, signing.Options{})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.BaseURL = base
	finisher := finalize.New(db, disk, cfg)
	tmpl := templates.New(db, envelopes)
	api, err := New(db, envelopes, tmpl, signer, finisher, Options{BaseURL: base, Shell: fstest.MapFS{"index.html": {Data: []byte(shellHTML)}}, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	outbox := mail.NewOutbox(db, finisher.DeliveryTransport(signer.DeliveryTransport(transport)), mail.OutboxOptions{Blobs: files, Logger: logger})
	for _, r := range []interface{ Register(*jobs.Queue) error }{signer, finisher, outbox, api.Webhooks()} {
		if err := r.Register(queue); err != nil {
			t.Fatal(err)
		}
	}
	keys := apikey.New(db)
	session := http.NewServeMux()
	keys.Routes(session)
	tmpl.Routes(session)
	v1 := http.NewServeMux()
	api.Routes(v1)
	root := http.NewServeMux()
	api.EmbedRoutes(root)
	root.Handle("/v1/", Authenticate(keys.RequireAPIKey, v1))
	root.Handle("/api/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		org := r.Header.Get("X-Test-Org")
		session.ServeHTTP(w, r.WithContext(actor.With(r.Context(), actor.Actor{UserID: org + "-owner", OrgID: org, Role: "owner", Via: actor.ViaSession})))
	}))
	srv.Config.Handler = root
	srv.Start()
	t.Cleanup(srv.Close)
	if err := queue.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = queue.Stop(stop)
	})

	f := &fixture{t: t, db: db, base: base, client: srv.Client(), mail: transport, api: api, envelopes: envelopes,
		keys: map[string]string{}, keyIDs: map[string]string{}}
	for _, org := range []string{"acme", "other"} {
		now := store.Now()
		f.exec("INSERT INTO organizations (id,name,slug,created_at) VALUES (?,?,?,?)", org, org, org, now)
		f.exec("INSERT INTO users (id,display_name,email,email_verified,created_at) VALUES (?,?,?,?,?)", org+"-owner", "Owner "+org, org+"@example.test", true, now)
		f.exec("INSERT INTO memberships (org_id,user_id,role,created_at) VALUES (?,?,'owner',?)", org, org+"-owner", now)
		var created struct {
			Key    string `json:"key"`
			APIKey struct {
				ID string `json:"id"`
			} `json:"api_key"`
		}
		f.session(org, "POST", "/api/api-keys", map[string]any{"name": "test"}, 201, &created)
		f.keys[org], f.keyIDs[org] = created.Key, created.APIKey.ID
	}
	return f
}

func (f *fixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(f.t.Context(), q, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) do(req *http.Request) (*http.Response, []byte) {
	f.t.Helper()
	res, err := f.client.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	return res, b
}

func (f *fixture) request(method, path string, body any, header ...string) *http.Request {
	f.t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			f.t.Fatal(err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(f.t.Context(), method, f.base+path, r)
	if err != nil {
		f.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	return req
}

func (f *fixture) session(org, method, path string, body any, want int, out any) {
	f.t.Helper()
	res, b := f.do(f.request(method, path, body, "X-Test-Org", org))
	if res.StatusCode != want {
		f.t.Fatalf("%s %s = %d, want %d: %s", method, path, res.StatusCode, want, b)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			f.t.Fatal(err)
		}
	}
}

// v1 calls the public API as org's key and decodes the answer into out.
func (f *fixture) v1(org, method, path string, body any, want int, out any) []byte {
	f.t.Helper()
	res, b := f.do(f.request(method, path, body, "Authorization", "Bearer "+f.keys[org]))
	if res.StatusCode != want {
		f.t.Fatalf("%s %s = %d, want %d: %s", method, path, res.StatusCode, want, b)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			f.t.Fatalf("%s %s: %v: %s", method, path, err, b)
		}
	}
	return b
}

// v1Error checks a v1 error body {"error":{"type","message"}}.
func v1Error(t *testing.T, b []byte, kind string) {
	t.Helper()
	var e struct {
		Error struct {
			Type, Message string
		}
	}
	if err := json.Unmarshal(b, &e); err != nil || e.Error.Type != kind || e.Error.Message == "" {
		t.Fatalf("body %s, want a v1 %q error", b, kind)
	}
}

type created struct {
	Request Request `json:"signature_request"`
}

const contract = "# Lease\n\nTerms.\n\n{{signature:Tenant}}\n\n{{text:Tenant:Unit}}\n\n{{signature:Landlord}}\n"

func (f *fixture) create(org string, body map[string]any) Request {
	f.t.Helper()
	if body["content"] == nil {
		body["content"] = contract
	}
	var out created
	f.v1(org, "POST", "/v1/signature_requests", body, 201, &out)
	return out.Request
}

func signers(list ...map[string]any) []map[string]any { return list }

// waitMail waits for a message of kind to address and returns its signing token.
func (f *fixture) waitMail(kind, to string) string {
	f.t.Helper()
	re := regexp.MustCompile(regexp.QuoteMeta(f.base) + `/sign/([A-Za-z0-9_-]+)`)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, m := range f.mail.Sent() {
			if m.Kind == kind && strings.EqualFold(m.To.Email, to) {
				if match := re.FindStringSubmatch(m.Text); match != nil {
					return match[1]
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	f.t.Fatalf("no %s mail to %s; sent %d", kind, to, f.mail.Count())
	return ""
}

func (f *fixture) mailsTo(to string) []mail.Message {
	var out []mail.Message
	for _, m := range f.mail.Sent() {
		if strings.EqualFold(m.To.Email, to) {
			out = append(out, m)
		}
	}
	return out
}

// live reports whether a signing token still opens a session, through the embed page.
func (f *fixture) live(token string) bool {
	f.t.Helper()
	res, b := f.do(f.request("GET", "/embed/sign/"+token, nil))
	if res.StatusCode != 200 {
		f.t.Fatalf("embed page = %d", res.StatusCode)
	}
	switch {
	case bytes.Contains(b, []byte(bootstrapPath)):
		return true
	case bytes.Contains(b, []byte(invalidPath)):
		return false
	}
	f.t.Fatalf("embed page without a bootstrap script: %s", b)
	return false
}

func TestCreateAndRead(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		r := f.create("acme", map[string]any{
			"title":    "Lease",
			"message":  "Please sign",
			"metadata": map[string]any{"crm_id": "42", "nested": map[string]any{"a": 1}},
			"signers": signers(
				map[string]any{"name": "Tina Tenant", "email": "tina@example.test", "role": "Tenant", "delivery": "url"},
				map[string]any{"name": "Larry Landlord", "email": "larry@example.test", "role": "Landlord"},
			),
		})
		if !strings.HasPrefix(r.ID, "sr_") || r.Status != "sent" || r.Complete || r.Declined || r.Order != "everyone" || r.Test ||
			r.Title != "Lease" || r.FilesURL != "/v1/signature_requests/"+r.ID+"/files" || len(r.Signers) != 2 {
			t.Fatalf("created %+v", r)
		}
		if string(r.Metadata) != `{"crm_id":"42","nested":{"a":1}}` {
			t.Fatalf("metadata %s", r.Metadata)
		}
		tina, larry := r.Signers[0], r.Signers[1]
		if tina.Email != "tina@example.test" || !strings.HasPrefix(tina.ID, "sig_") || tina.Status != "pending" {
			t.Fatalf("tina %+v", tina)
		}
		token, ok := strings.CutPrefix(tina.SigningURL, f.base+"/sign/")
		if !ok || tina.EmbedURL != f.base+"/embed/sign/"+token {
			t.Fatalf("url signer links %q %q", tina.SigningURL, tina.EmbedURL)
		}
		if larry.SigningURL != "" || larry.EmbedURL != "" {
			t.Fatalf("an email signer got a URL: %+v", larry)
		}
		// The email signer is invited by email; the URL signer's returned link is the live one.
		larryToken := f.waitMail(mail.KindSigningRequest, "larry@example.test")
		for _, m := range f.mailsTo("tina@example.test") {
			if strings.Contains(m.Text, token) {
				t.Fatal("the URL signer's returned link was also emailed")
			}
		}
		if !f.live(token) || !f.live(larryToken) {
			t.Fatal("a signing link does not work")
		}

		var got created
		f.v1("acme", "GET", "/v1/signature_requests/"+r.ID, nil, 200, &got)
		g := got.Request
		if g.ID != r.ID || g.Signers[0].SigningURL != "" || string(g.Metadata) != string(r.Metadata) || g.Message != "Please sign" {
			t.Fatalf("read %+v", g)
		}
		// A view, as the signing page records it, is shown.
		if g.Signers[0].Status != "pending" || g.Signers[0].ViewedAt != nil {
			t.Fatalf("unviewed signer: %+v", g.Signers[0])
		}
		if err := f.envelopes.MarkViewed(t.Context(), strings.TrimPrefix(r.ID, "sr_"), strings.TrimPrefix(tina.ID, "sig_")); err != nil {
			t.Fatal(err)
		}
		f.v1("acme", "GET", "/v1/signature_requests/"+r.ID, nil, 200, &got)
		if s := got.Request.Signers[0]; s.Status != "viewed" || s.ViewedAt == nil || got.Request.Signers[1].Status != "pending" {
			t.Fatalf("view not shown: %+v", got.Request.Signers)
		}

		// Unknown, malformed and foreign ids are 404 in the v1 shape.
		for _, path := range []string{"/v1/signature_requests/sr_nope", "/v1/signature_requests/" + strings.TrimPrefix(r.ID, "sr_"), "/v1/templates/tmpl_nope"} {
			v1Error(t, f.v1("acme", "GET", path, nil, 404, nil), "not_found")
		}
		v1Error(t, f.v1("acme", "GET", "/v1/signature_requests/"+r.ID+"/files", nil, 404, nil), "not_found")
	})
}

func TestValidation(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		one := signers(map[string]any{"name": "A", "email": "a@example.test", "role": "Tenant"})
		for name, body := range map[string]map[string]any{
			"no signers":   {"content": contract, "signers": []any{}},
			"bad delivery": {"content": contract, "signers": signers(map[string]any{"name": "A", "email": "a@example.test", "delivery": "sms"})},
			"cc":           {"content": contract, "signers": signers(map[string]any{"name": "A", "email": "a@example.test", "role": "CC"})},
			"bad order":    {"content": contract, "signers": one, "signing_order": "random"},
			"no document":  {"signers": one},
			"no signature": {"content": "# Hi\n", "signers": one},
			"bad email":    {"content": contract, "signers": signers(map[string]any{"name": "A", "email": "nope"})},
			"bad mapping":  {"content": contract, "signers": one, "fields": []any{map[string]any{"type": "text", "signer_index": 0, "page": 1, "x": 10, "y": 10, "width": 50, "height": 20, "mapping_key": "Bad Key"}}},
			"big metadata": {"content": contract, "signers": one, "metadata": map[string]any{"x": strings.Repeat("a", 17<<10)}},
		} {
			if name == "no document" {
				delete(body, "content")
				var out map[string]any
				b := f.v1("acme", "POST", "/v1/signature_requests", body, 422, &out)
				v1Error(t, b, "validation_error")
				continue
			}
			b := f.v1("acme", "POST", "/v1/signature_requests", body, 422, nil)
			v1Error(t, b, "validation_error")

			if !bytes.Contains(b, []byte(`"details"`)) {
				t.Errorf("%s: no details: %s", name, b)
			}
		}
		v1Error(t, f.v1("acme", "GET", "/v1/signature_requests?page=0", nil, 400, nil), "invalid_request")
		res, b := f.do(f.request("POST", "/v1/signature_requests", nil, "Authorization", "Bearer "+f.keys["acme"], "Content-Type", "application/json"))
		if res.StatusCode != 400 {
			t.Fatalf("empty body = %d", res.StatusCode)
		}
		v1Error(t, b, "invalid_request")
		// No request was left behind by the refused requests (a draft refused at send is deleted).
		var n int
		if err := db.QueryRowContext(t.Context(), "SELECT count(*) FROM envelopes WHERE deleted_at IS NULL").Scan(&n); err != nil || n != 0 {
			t.Fatalf("%d envelopes after refused requests (%v)", n, err)
		}
	})
}

func TestAuthentication(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		for _, auth := range []string{"", "Bearer nope", "Bearer vsk_live_" + strings.Repeat("a", 40), "Basic " + f.keys["acme"]} {
			req := f.request("GET", "/v1/signature_requests", nil)
			if auth != "" {
				req.Header.Set("Authorization", auth)
			}
			res, b := f.do(req)
			if res.StatusCode != 401 || res.Header.Get("WWW-Authenticate") != "Bearer" {
				t.Fatalf("%q = %d", auth, res.StatusCode)
			}
			v1Error(t, b, "unauthorized")
		}
		f.v1("acme", "GET", "/v1/signature_requests", nil, 200, nil)
		// A revoked key is refused in the v1 shape.
		f.session("acme", "DELETE", "/api/api-keys/"+f.keyIDs["acme"], nil, 204, nil)
		v1Error(t, f.v1("acme", "GET", "/v1/signature_requests", nil, 401, nil), "unauthorized")
		v1Error(t, f.v1("acme", "GET", "/v1/nope", nil, 401, nil), "unauthorized")
		// A key is not a session: it cannot manage keys.
		res, _ := f.do(f.request("GET", "/api/api-keys", nil, "Authorization", "Bearer "+f.keys["other"]))
		if res.StatusCode != 403 {
			t.Fatalf("key management with a key = %d", res.StatusCode)
		}
		v1Error(t, f.v1("other", "GET", "/v1/nope", nil, 404, nil), "not_found")
	})
}

func TestOrganisationIsolation(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		r := f.create("acme", map[string]any{"title": "Mine", "signers": signers(
			map[string]any{"name": "Tina", "email": "tina@example.test", "role": "Tenant", "delivery": "url"},
			map[string]any{"name": "Larry", "email": "larry@example.test", "role": "Landlord", "delivery": "url"})})
		var list struct {
			Requests   []Request  `json:"signature_requests"`
			Pagination pagination `json:"pagination"`
		}
		f.v1("other", "GET", "/v1/signature_requests", nil, 200, &list)
		if len(list.Requests) != 0 || list.Pagination.TotalCount != 0 {
			t.Fatalf("another org lists %+v", list)
		}
		id := r.ID
		sig := r.Signers[0].ID
		for _, c := range []struct{ method, path string }{
			{"GET", "/v1/signature_requests/" + id},
			{"POST", "/v1/signature_requests/" + id + "/cancel"},
			{"GET", "/v1/signature_requests/" + id + "/files"},
			{"GET", "/v1/signature_requests/" + id + "/signers/" + sig + "/signing_url"},
		} {
			v1Error(t, f.v1("other", c.method, c.path, nil, 404, nil), "not_found")
		}
		v1Error(t, f.v1("other", "POST", "/v1/signature_requests/"+id+"/remind", map[string]any{"email_address": "tina@example.test"}, 404, nil), "not_found")
		// Another org's signer id on one's own request is not found either.
		mine := f.create("other", map[string]any{"signers": signers(map[string]any{"name": "O", "email": "o@example.test", "role": "Tenant"})})
		v1Error(t, f.v1("other", "GET", "/v1/signature_requests/"+mine.ID+"/signers/"+sig+"/signing_url", nil, 404, nil), "not_found")
		// The request is untouched.
		var got created
		f.v1("acme", "GET", "/v1/signature_requests/"+id, nil, 200, &got)
		if got.Request.Status != "sent" {
			t.Fatalf("status %s", got.Request.Status)
		}
	})
}

func TestSequentialSigningURL(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		r := f.create("acme", map[string]any{"signing_order": "one_at_a_time", "signers": signers(
			map[string]any{"name": "Second", "email": "second@example.test", "role": "Landlord", "order": 5, "delivery": "url"},
			map[string]any{"name": "First", "email": "first@example.test", "role": "Tenant", "order": 1, "delivery": "url"})})
		if r.Order != "one_at_a_time" {
			t.Fatalf("order %s", r.Order)
		}
		var first, second Signer
		for _, s := range r.Signers {
			switch s.Email {
			case "first@example.test":
				first = s
			case "second@example.test":
				second = s
			}
		}
		if first.Order != 0 || second.Order != 1 {
			t.Fatalf("orders %d %d", first.Order, second.Order)
		}
		if first.SigningURL == "" || second.SigningURL != "" {
			t.Fatalf("at send only the first signer gets a link: %+v %+v", first, second)
		}
		var urlSigners int
		if err := db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM signers WHERE envelope_id=? AND url_delivery", strings.TrimPrefix(r.ID, "sr_")).Scan(&urlSigners); err != nil || urlSigners != 2 {
			t.Fatalf("persisted URL delivery signers %d, want 2: %v", urlSigners, err)
		}
		// Before their turn, the second signer's link is refused with 409.
		path := "/v1/signature_requests/" + r.ID + "/signers/"
		v1Error(t, f.v1("acme", "GET", path+second.ID+"/signing_url", nil, 409, nil), "conflict")
		// The first signer's link can be issued again: the earlier one stops working.
		var link struct {
			SigningURL string    `json:"signing_url"`
			EmbedURL   string    `json:"embed_url"`
			ExpiresAt  time.Time `json:"expires_at"`
		}
		res, b := f.do(f.request("GET", path+first.ID+"/signing_url", nil, "Authorization", "Bearer "+f.keys["acme"]))
		if res.StatusCode != 200 || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("signing_url = %d %s", res.StatusCode, res.Header.Get("Cache-Control"))
		}
		if err := json.Unmarshal(b, &link); err != nil || link.SigningURL == first.SigningURL || link.ExpiresAt.IsZero() {
			t.Fatalf("reissued %s", b)
		}
		oldToken := strings.TrimPrefix(first.SigningURL, f.base+"/sign/")
		newToken := strings.TrimPrefix(link.SigningURL, f.base+"/sign/")
		if f.live(oldToken) || !f.live(newToken) {
			t.Fatal("reissuing did not replace the link")
		}
		if link.EmbedURL != f.base+"/embed/sign/"+newToken {
			t.Fatalf("embed_url %s", link.EmbedURL)
		}
		// After the first signature commits, the integration can fetch the next signer's URL.
		eid, sid := strings.TrimPrefix(r.ID, "sr_"), strings.TrimPrefix(first.ID, "sig_")
		fields, err := f.envelopes.FieldsForSigner(t.Context(), eid, sid)
		if err != nil {
			t.Fatal(err)
		}
		var submissions []envelope.Submission
		for _, field := range fields {
			submissions = append(submissions, envelope.Submission{ID: field.ID, Value: "Accepted"})
		}
		if err := f.envelopes.MarkSigned(t.Context(), eid, sid, "I agree.", submissions...); err != nil {
			t.Fatal(err)
		}
		f.v1("acme", "GET", path+second.ID+"/signing_url", nil, 200, &link)
		secondToken := strings.TrimPrefix(link.SigningURL, f.base+"/sign/")
		if !f.live(secondToken) {
			t.Fatal("second signer's URL did not open their session")
		}
		// Once cancelled, no link is issued.
		var cancelled created
		f.v1("acme", "POST", "/v1/signature_requests/"+r.ID+"/cancel", nil, 200, &cancelled)
		if cancelled.Request.Status != "cancelled" {
			t.Fatalf("cancel %+v", cancelled.Request)
		}
		v1Error(t, f.v1("acme", "GET", path+first.ID+"/signing_url", nil, 409, nil), "conflict")
		v1Error(t, f.v1("acme", "POST", "/v1/signature_requests/"+r.ID+"/cancel", nil, 422, nil), "validation_error")
		if f.live(secondToken) {
			t.Fatal("a cancelled request's link still works")
		}
	})
}

func TestIssueLinkRevokesEmailedLink(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		r := f.create("acme", map[string]any{"signers": signers(map[string]any{"name": "Erin", "email": "erin@example.test", "role": "Tenant"})})
		emailed := f.waitMail(mail.KindSigningRequest, "erin@example.test")
		var link struct {
			SigningURL string `json:"signing_url"`
		}
		f.v1("acme", "GET", "/v1/signature_requests/"+r.ID+"/signers/"+r.Signers[0].ID+"/signing_url", nil, 200, &link)
		if f.live(emailed) {
			t.Fatal("the emailed link still works after a URL was issued")
		}
		if !f.live(strings.TrimPrefix(link.SigningURL, f.base+"/sign/")) {
			t.Fatal("the issued link does not work")
		}
	})
}

func TestRemind(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		r := f.create("acme", map[string]any{"signers": signers(map[string]any{"name": "Erin", "email": "erin@example.test", "role": "Tenant"})})
		f.waitMail(mail.KindSigningRequest, "erin@example.test")
		path := "/v1/signature_requests/" + r.ID + "/remind"
		v1Error(t, f.v1("acme", "POST", path, map[string]any{"email_address": "nobody@example.test"}, 404, nil), "not_found")
		v1Error(t, f.v1("acme", "POST", path, map[string]any{}, 400, nil), "invalid_request")
		var ok struct{ Message string }
		f.v1("acme", "POST", path, map[string]any{"email_address": "ERIN@example.test"}, 200, &ok)
		if ok.Message != "Reminder sent" {
			t.Fatalf("remind %+v", ok)
		}
		f.waitMail(mail.KindReminder, "erin@example.test")
		f.v1("acme", "POST", "/v1/signature_requests/"+r.ID+"/cancel", nil, 200, nil)
		v1Error(t, f.v1("acme", "POST", path, map[string]any{"email_address": "erin@example.test"}, 422, nil), "validation_error")
	})
}

func TestListPagination(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		var ids []string
		for i := range 5 {
			r := f.create("acme", map[string]any{"title": fmt.Sprintf("R%d", i), "signers": signers(map[string]any{"name": "A", "email": "a@example.test", "role": "Tenant", "delivery": "url"})})
			ids = append(ids, r.ID)
		}
		f.create("other", map[string]any{"signers": signers(map[string]any{"name": "B", "email": "b@example.test", "role": "Tenant", "delivery": "url"})})
		seen := map[string]bool{}
		for page, want := range []int{2, 2, 1, 0} {
			var list struct {
				Requests   []Request  `json:"signature_requests"`
				Pagination pagination `json:"pagination"`
			}
			f.v1("acme", "GET", fmt.Sprintf("/v1/signature_requests?per_page=2&page=%d", page+1), nil, 200, &list)
			if len(list.Requests) != want || list.Pagination != (pagination{Page: page + 1, PerPage: 2, TotalPages: 3, TotalCount: 5}) {
				t.Fatalf("page %d: %d requests, %+v", page+1, len(list.Requests), list.Pagination)
			}
			for _, r := range list.Requests {
				if seen[r.ID] {
					t.Fatalf("%s on two pages", r.ID)
				}
				seen[r.ID] = true
			}
		}
		for _, id := range ids {
			if !seen[id] {
				t.Fatalf("%s never listed", id)
			}
		}
		var list struct {
			Pagination pagination `json:"pagination"`
		}
		f.v1("acme", "GET", "/v1/signature_requests?per_page=500", nil, 200, &list)
		if list.Pagination.PerPage != 100 || list.Pagination.TotalPages != 1 {
			t.Fatalf("per_page cap %+v", list.Pagination)
		}
	})
}

func TestMultipartCreateWithFields(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		doc, err := markdown.Render([]byte("# Plain document\n\nNo tokens."), markdown.Options{Title: "Plain"})
		if err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(map[string]any{
			"title": "Uploaded", "test_mode": true,
			"signers": signers(map[string]any{"name": "A", "email": "a@example.test", "delivery": "url"}),
			"fields": []any{
				map[string]any{"type": "signature", "signer_index": 0, "page": 1, "x": 72, "y": 600, "width": 150, "height": 40},
				map[string]any{"type": "text", "signer_index": 0, "page": 1, "x": 72, "y": 500, "width": 150, "height": 20, "mapping_key": "unit_no", "required": false},
			},
		})
		var body bytes.Buffer
		w := multipart.NewWriter(&body)
		part, _ := w.CreateFormFile("file", "doc.pdf")
		_, _ = part.Write(doc.PDF)
		_ = w.WriteField("data", string(data))
		_ = w.Close()
		req := f.request("POST", "/v1/signature_requests", nil, "Authorization", "Bearer "+f.keys["acme"], "Content-Type", w.FormDataContentType())
		req.Body = io.NopCloser(&body)
		res, b := f.do(req)
		if res.StatusCode != 201 {
			t.Fatalf("multipart create = %d: %s", res.StatusCode, b)
		}
		var out created
		if err := json.Unmarshal(b, &out); err != nil || !out.Request.Test || out.Request.Title != "Uploaded" {
			t.Fatalf("created %s", b)
		}
		e, err := f.envelopes.Get(t.Context(), actor.Actor{OrgID: "acme"}, strings.TrimPrefix(out.Request.ID, "sr_"))
		if err != nil {
			t.Fatal(err)
		}
		if len(e.Fields) != 2 {
			t.Fatalf("fields %+v", e.Fields)
		}
		var text envelope.Field
		for _, fl := range e.Fields {
			if fl.Type == "text" {
				text = fl
			}
		}
		if text.MappingKey != "unit_no" || text.Required || text.X <= 0 || text.X >= 1 || text.Y <= 0 || text.Y >= 1 {
			t.Fatalf("text field %+v", text)
		}

		// Signed (as the signing page does it), finalized by the queue: files and form_data.
		var values []envelope.Submission
		for _, fl := range e.Fields {
			v := "Ann Signer"
			if fl.Type == "text" {
				v = "4B"
			}
			values = append(values, envelope.Submission{ID: fl.ID, Value: v})
		}
		if err := f.envelopes.MarkSigned(t.Context(), e.ID[len("sr_"):], strings.TrimPrefix(e.Signers[0].ID, "sig_"), "I agree.", values...); err != nil {
			t.Fatal(err)
		}
		var done created
		for deadline := time.Now().Add(20 * time.Second); ; {
			f.v1("acme", "GET", "/v1/signature_requests/"+out.Request.ID, nil, 200, &done)
			if done.Request.Status == "completed" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("not completed: %+v", done.Request)
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !done.Request.Complete || done.Request.Signers[0].Status != "signed" || done.Request.Signers[0].SignedAt == nil ||
			len(done.Request.FormData) != 1 || done.Request.FormData["unit_no"] != "4B" {
			t.Fatalf("completed %+v", done.Request)
		}
		var pdf []byte
		for deadline := time.Now().Add(20 * time.Second); ; {
			res, b := f.do(f.request("GET", "/v1/signature_requests/"+out.Request.ID+"/files", nil, "Authorization", "Bearer "+f.keys["acme"]))
			if res.StatusCode == 200 {
				if res.Header.Get("Content-Type") != "application/pdf" || !strings.Contains(res.Header.Get("Content-Disposition"), "signed.pdf") {
					t.Fatalf("files headers %v", res.Header)
				}
				pdf = b
				break
			}
			if res.StatusCode != 404 || time.Now().After(deadline) {
				t.Fatalf("files = %d %s", res.StatusCode, b)
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !bytes.HasPrefix(pdf, []byte("%PDF-")) {
			t.Fatal("signed file is not a PDF")
		}
		v1Error(t, f.v1("acme", "POST", "/v1/signature_requests/"+out.Request.ID+"/cancel", nil, 422, nil), "validation_error")
	})
}

func TestTemplates(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		ctx := t.Context()
		owner := actor.Actor{UserID: "acme-owner", OrgID: "acme", Role: "owner", Via: actor.ViaSession}
		doc, err := f.envelopes.Upload(ctx, owner, envelope.Source{Title: "Lease", Markdown: []byte("# Lease\n\nTerms.")})
		if err != nil {
			t.Fatal(err)
		}
		var tmpl struct {
			Template templates.Template `json:"template"`
		}
		f.session("acme", "POST", "/api/templates", map[string]any{
			"name": "Lease", "description": "Standard lease", "document_id": doc.ID, "signing_order": "sequential",
			"roles": []any{map[string]any{"name": "Tenant", "order": 1}, map[string]any{"name": "Landlord", "order": 2}},
			"fields": []any{
				map[string]any{"role": "Tenant", "type": "signature", "page": 1, "x": .1, "y": .5, "width": .2, "height": .05, "required": true, "mapping_key": "tenant_sig"},
				map[string]any{"role": "Landlord", "type": "signature", "page": 1, "x": .5, "y": .5, "width": .2, "height": .05, "required": true},
				map[string]any{"role": "Tenant", "type": "text", "page": 1, "x": .1, "y": .6, "width": .2, "height": .05, "mapping_key": "unit"},
			},
		}, 201, &tmpl)
		id := tmpl.Template.ID

		var list struct {
			Templates  []templateSummary `json:"templates"`
			Pagination pagination        `json:"pagination"`
		}
		f.v1("acme", "GET", "/v1/templates", nil, 200, &list)
		if len(list.Templates) != 1 || list.Templates[0].ID != id || list.Templates[0].Roles != 2 || list.Templates[0].Fields != 3 ||
			list.Templates[0].Order != "one_at_a_time" || list.Pagination.TotalCount != 1 {
			t.Fatalf("list %+v", list)
		}
		f.v1("other", "GET", "/v1/templates", nil, 200, &list)
		if len(list.Templates) != 0 {
			t.Fatal("another org lists the template")
		}
		v1Error(t, f.v1("other", "GET", "/v1/templates/"+id, nil, 404, nil), "not_found")

		var got struct {
			Template struct {
				Roles []struct {
					ID    string `json:"id"`
					Name  string `json:"name"`
					Order int    `json:"order"`
				} `json:"roles"`
				Fields []map[string]any `json:"fields"`
			} `json:"template"`
		}
		f.v1("acme", "GET", "/v1/templates/"+id, nil, 200, &got)
		if len(got.Template.Roles) != 2 || got.Template.Roles[0].Order != 0 || len(got.Template.Fields) != 3 {
			t.Fatalf("template %+v", got.Template)
		}
		// Points: x is a fraction of a page some hundreds of points wide.
		if x := got.Template.Fields[0]["x"].(float64); x < 20 || x > 100 {
			t.Fatalf("x %v", x)
		}

		if got.Template.Fields[0]["mapping_key"] != "tenant_sig" || got.Template.Fields[1]["mapping_key"] != nil {
			t.Fatalf("unexpected template mapping keys: %+v", got.Template.Fields)
		}

		var out created
		f.v1("acme", "POST", "/v1/signature_requests/send_with_template", map[string]any{
			"template_id": id, "title": "Lease for Unit 4", "metadata": map[string]any{"unit": "4"},
			"custom_fields":      map[string]any{"anything": "ignored", "unit": "4B"},
			"cc_email_addresses": []string{"observer@example.test"},
			"signers": signers(
				map[string]any{"role": "landlord", "name": "Larry", "email": "larry@example.test"},
				map[string]any{"role_id": got.Template.Roles[0].ID, "name": "Tina", "email": "tina@example.test", "delivery": "url"},
			),
		}, 201, &out)
		r := out.Request
		if len(r.CC) != 1 || r.CC[0] != "observer@example.test" || r.Title != "Lease for Unit 4" || r.Order != "one_at_a_time" || string(r.Metadata) != `{"unit":"4"}` || len(r.Signers) != 2 {
			t.Fatalf("from template %+v", r)
		}
		var urlRecipient string
		if err := db.QueryRowContext(t.Context(), "SELECT email FROM signers WHERE envelope_id=? AND url_delivery", strings.TrimPrefix(r.ID, "sr_")).Scan(&urlRecipient); err != nil || urlRecipient != "tina@example.test" {
			t.Fatalf("template URL recipient %q: %v", urlRecipient, err)
		}
		var unit string
		if err := db.QueryRowContext(t.Context(), "SELECT default_value FROM fields WHERE envelope_id=? AND mapping_key=?", strings.TrimPrefix(r.ID, "sr_"), "unit").Scan(&unit); err != nil || unit != "4B" {
			t.Fatalf("mapped field default = %q, error %v", unit, err)
		}
		for _, s := range r.Signers {
			if (s.Email == "tina@example.test") != (s.SigningURL != "") {
				t.Fatalf("signer links %+v", r.Signers)
			}
		}
		for name, body := range map[string]map[string]any{
			"unknown role": {"template_id": id, "signers": signers(map[string]any{"role": "Guarantor", "name": "G", "email": "g@example.test"})},
			"test mode":    {"template_id": id, "test_mode": true, "signers": signers(map[string]any{"role": "Tenant", "name": "T", "email": "t@example.test"})},
			"duplicate role": {"template_id": id, "signers": signers(
				map[string]any{"role": "Tenant", "name": "T", "email": "t@example.test"},
				map[string]any{"role": "Tenant", "name": "U", "email": "u@example.test"})},
		} {
			t.Log(name)
			v1Error(t, f.v1("acme", "POST", "/v1/signature_requests/send_with_template", body, 422, nil), "validation_error")
		}
		v1Error(t, f.v1("other", "POST", "/v1/signature_requests/send_with_template", map[string]any{"template_id": id,
			"signers": signers(map[string]any{"role": "Tenant", "name": "T", "email": "t@example.test"})}, 404, nil), "not_found")
	})
}

func TestWebhookEndpoints(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		// The production client refuses non-public and plain-http URLs.
		v1Error(t, f.v1("acme", "POST", "/v1/webhooks", map[string]any{"url": "http://127.0.0.1/hook"}, 422, nil), "validation_error")
		v1Error(t, f.v1("acme", "POST", "/v1/webhooks", map[string]any{"url": "https://localhost/hook"}, 422, nil), "validation_error")
		v1Error(t, f.v1("acme", "POST", "/v1/webhooks", map[string]any{}, 400, nil), "invalid_request")
		var list struct {
			Endpoints []json.RawMessage `json:"webhook_endpoints"`
		}
		f.v1("acme", "GET", "/v1/webhooks", nil, 200, &list)
		if list.Endpoints == nil || len(list.Endpoints) != 0 {
			t.Fatalf("list %+v", list)
		}
		// An endpoint inserted for acme (no network in tests) is managed only by acme's key.
		f.exec("INSERT INTO webhook_endpoints (org_id,url,events,secret,created_at) VALUES ('acme','https://hooks.example.test/x','[]','whsec_x',?)", store.Now())
		var id int64
		if err := db.QueryRowContext(t.Context(), "SELECT id FROM webhook_endpoints").Scan(&id); err != nil {
			t.Fatal(err)
		}
		path := fmt.Sprintf("/v1/webhooks/%d", id)
		b := f.v1("acme", "GET", path, nil, 200, nil)
		if bytes.Contains(b, []byte("whsec_x")) {
			t.Fatal("the secret is shown after creation")
		}
		v1Error(t, f.v1("other", "GET", path, nil, 404, nil), "not_found")
		v1Error(t, f.v1("other", "PATCH", path, map[string]any{"enabled": false}, 404, nil), "not_found")
		v1Error(t, f.v1("other", "POST", path+"/test", nil, 404, nil), "not_found")
		v1Error(t, f.v1("other", "DELETE", path, nil, 404, nil), "not_found")
		v1Error(t, f.v1("acme", "PATCH", path, map[string]any{"events": []string{"nope"}}, 422, nil), "validation_error")
		var patched struct {
			Endpoint struct {
				Enabled bool     `json:"enabled"`
				Events  []string `json:"events"`
			} `json:"webhook_endpoint"`
		}
		f.v1("acme", "PATCH", path, map[string]any{"enabled": false, "events": []string{"signature_request.completed"}}, 200, &patched)
		if patched.Endpoint.Enabled || len(patched.Endpoint.Events) != 1 {
			t.Fatalf("patched %+v", patched)
		}
		v1Error(t, f.v1("acme", "POST", path+"/test", nil, 422, nil), "validation_error")
		f.v1("acme", "PATCH", path, map[string]any{"enabled": true}, 200, nil)
		f.v1("acme", "POST", path+"/test", nil, 200, nil)
		f.v1("acme", "DELETE", path, nil, 204, nil)
		v1Error(t, f.v1("acme", "GET", path, nil, 404, nil), "not_found")
	})
}

func TestWebhookRender(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		r := f.create("acme", map[string]any{"metadata": map[string]any{"k": "v"}, "signers": signers(map[string]any{"name": "A", "email": "a@example.test", "role": "Tenant", "delivery": "url"})})
		id := strings.TrimPrefix(r.ID, "sr_")
		raw, err := f.api.renderWebhook(t.Context(), "acme", id)
		if err != nil {
			t.Fatal(err)
		}
		var got Request
		if err := json.Unmarshal(raw, &got); err != nil || got.ID != r.ID || string(got.Metadata) != `{"k":"v"}` || got.Signers[0].SigningURL != "" {
			t.Fatalf("payload %s", raw)
		}
		if _, err := f.api.renderWebhook(t.Context(), "other", id); !notFound(err) {
			t.Fatalf("rendered for another org: %v", err)
		}
	})
}

func TestEmbedPage(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		r := f.create("acme", map[string]any{"signers": signers(map[string]any{"name": "A", "email": "a@example.test", "role": "Tenant", "delivery": "url"})})
		token := strings.TrimPrefix(r.Signers[0].EmbedURL, f.base+"/embed/sign/")
		res, b := f.do(f.request("GET", "/embed/sign/"+token, nil))
		if res.StatusCode != 200 || !bytes.Contains(b, []byte(`<head><script src="`+bootstrapPath+`"></script>`)) {
			t.Fatalf("embed = %d %s", res.StatusCode, b)
		}
		csp := res.Header.Get("Content-Security-Policy")
		if !strings.Contains(csp, "frame-ancestors 'self' https:") || strings.Contains(csp, "frame-ancestors 'none'") ||
			!strings.Contains(csp, "connect-src "+f.base+"/api/sign/") || res.Header.Get("X-Frame-Options") != "" {
			t.Fatalf("headers %v", res.Header)
		}
		if res.Header.Get("Referrer-Policy") != "no-referrer" || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("token page caching/referrer headers %v", res.Header)
		}
		var cookie *http.Cookie
		for _, c := range res.Cookies() {
			cookie = c
		}
		if cookie == nil || cookie.SameSite != http.SameSiteNoneMode || !cookie.Partitioned {
			t.Fatalf("embedded session cookie %+v", cookie)
		}
		res, b = f.do(f.request("GET", "/embed/sign/not-a-token", nil))
		if res.StatusCode != 200 || !bytes.Contains(b, []byte(invalidPath)) || len(res.Cookies()) != 0 {
			t.Fatalf("invalid token = %d %s", res.StatusCode, b)
		}
		for path, want := range scripts {
			res, b := f.do(f.request("GET", path, nil))
			if res.StatusCode != 200 || string(b) != want || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/javascript") {
				t.Fatalf("%s = %d %s", path, res.StatusCode, b)
			}
		}
	})
}

func TestCopiesAndCorrections(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		r := f.create("acme", map[string]any{
			"signers":            signers(map[string]any{"name": "Tenant", "email": "tenant@example.test", "role": "Tenant"}),
			"cc_email_addresses": []string{"first@example.test"},
		})
		if len(r.CC) != 1 || r.CC[0] != "first@example.test" || len(r.Signers) != 1 {
			t.Fatal("invalid create recipients")
		}
		path := "/v1/signature_requests/" + r.ID
		var out created
		f.v1("acme", "POST", path+"/correct", map[string]any{"cc_email_addresses": []string{"next@example.test"}, "signer": map[string]any{"id": r.Signers[0].ID, "email": "tenant2@example.test"}}, 200, &out)
		f.v1("acme", "GET", path, nil, 200, &out)
		if len(out.Request.Signers) != 1 || out.Request.Signers[0].Email != "tenant2@example.test" || strings.Join(out.Request.CC, ",") != "first@example.test,next@example.test" {
			t.Fatal("invalid corrected recipients")
		}
		f.v1("other", "POST", path+"/correct", map[string]any{"message": "unauthorized"}, 404, nil)
	})
}
