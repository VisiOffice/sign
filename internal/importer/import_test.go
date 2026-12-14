package importer

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/apikey"
	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/auth"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/finalize"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/markdown"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
	"github.com/VisiOffice/sign/internal/webhook"
)

type fixture struct {
	dir, token, secret string
	manifest           manifest
	pdf                map[string][]byte
}

func write(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}
func encoded(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func (f fixture) manifestFile(t *testing.T) {
	write(t, filepath.Join(f.dir, "manifest.json"), encoded(t, map[string]any{"format": "visisign-export/1", "exported_at": "2020-02-03T01:00:00Z", "source": "test-archive", "counts": f.manifest.Counts, "files": f.manifest.Files}))
}
func generate(t *testing.T) fixture {
	t.Helper()
	var key [24]byte
	rand.Read(key[:])
	f := fixture{dir: t.TempDir(), token: "vsk_" + hex.EncodeToString(key[:]), manifest: manifest{Counts: map[string]int{}, Files: map[string]string{}}, pdf: map[string][]byte{}}
	var err error
	f.secret, err = webhook.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(filepath.Join(f.dir, "files"), 0700); err != nil {
		t.Fatal(err)
	}
	refs := map[string]any{"page_sizes": []map[string]int{{"width": 612, "height": 792}}}
	for _, kind := range []string{"original", "signed", "certificate"} {
		pdf, err := markdown.Render([]byte(kind), markdown.Options{PageSize: markdown.PageLetter})
		if err != nil {
			t.Fatal(err)
		}
		f.pdf[kind] = pdf.PDF
		sum := digest(pdf.PDF)
		path := "files/" + sum + ".pdf"
		write(t, filepath.Join(f.dir, path), pdf.PDF)
		f.manifest.Files[path] = sum
		refs[kind] = map[string]string{"file": path, "sha256": sum}
	}
	basic := map[string]any{"original": refs["original"], "page_sizes": refs["page_sizes"]}
	const at = "2020-01-01T03:00:00+03:00"
	recs := map[string][]any{}
	for _, o := range []string{"a", "b"} {
		recs["organizations"] = append(recs["organizations"], map[string]string{"id": o, "slug": o, "name": "Organization " + o, "created_at": at})
	}
	recs["users"] = []any{
		map[string]any{"id": "shared", "email": "Alice@example.org", "name": "Alice", "email_verified": true, "created_at": at, "memberships": []any{map[string]string{"org_id": "b", "role": "member"}, map[string]string{"org_id": "a", "role": "owner"}}},
		map[string]any{"id": "pending", "email": "bob@example.org", "name": "Bob", "email_verified": false, "created_at": at, "memberships": []any{map[string]string{"org_id": "a", "role": "admin"}}}}
	rect := map[string]float64{"x": 0.2, "y": 0.3, "width": 0.1, "height": 0.1}
	for _, status := range []string{"completed", "sent", "draft", "expired", "voided", "declined"} {
		org := "a"
		if status == "draft" {
			org = "b"
		}
		e := map[string]any{"id": "sr_" + status, "org_id": org, "created_by": "shared", "title": status, "message": "Please sign", "created_at": at, "signing_order": "sequential", "status": status, "documents": basic, "fields": []any{}, "signers": []any{}}
		if status == "completed" {
			e["documents"] = refs
			e["completed_at"] = at
			e["sent_at"] = at
			e["signers"] = []any{map[string]any{"id": "sig_one", "name": "Ada", "email": "ada@example.org", "status": "signed", "signed_at": at, "viewed_at": at, "ip": "192.0.2.1", "user_agent": "example"}}
			e["fields"] = []any{map[string]any{"id": "f1", "type": "text", "page": 1, "rect": rect, "required": true, "signer_id": "sig_one", "mapping_key": "initial", "value": "A"}}
		}
		if status == "sent" {
			e["sent_at"] = at
		}
		recs["envelopes"] = append(recs["envelopes"], e)
	}
	recs["audit"] = []any{map[string]any{"envelope_id": "sr_completed", "time": at, "actor": map[string]string{"legacy": "ada"}, "action": "old.accepted", "event": map[string]any{"ip": "192.0.2.1", "sequence": int64(9007199254740993)}}}
	recs["templates"] = []any{map[string]any{"id": "tmpl_one", "org_id": "b", "name": "Template", "description": "Template description", "created_at": at, "signing_order": "parallel", "documents": basic, "roles": []any{map[string]string{"id": "r", "name": "Purchaser"}}, "fields": []any{map[string]any{"id": "f1", "type": "text", "page": 1, "rect": rect, "required": true, "role_id": "r", "value": "default"}}}}
	recs["api_keys"] = []any{map[string]any{"id": "oldkey", "org_id": "a", "created_by": "shared", "name": "Legacy", "sha256": digest([]byte(f.token)), "created_at": at}}
	recs["webhooks"] = []any{map[string]any{"id": "hook", "org_id": "b", "url": "https://receiver.example.org/events", "secret": f.secret, "events": []string{"signature_request.completed"}, "created_at": at}}
	for _, s := range streams {
		var lines bytes.Buffer
		for _, r := range recs[s] {
			lines.Write(encoded(t, r))
			lines.WriteByte('\n')
		}
		f.manifest.Counts[s] = len(recs[s])
		name := s + ".jsonl"
		f.manifest.Files[name] = digest(lines.Bytes())
		write(t, filepath.Join(f.dir, name), lines.Bytes())
	}
	f.manifestFile(t)
	return f
}

func archive(t *testing.T, dir string) string {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	err := fs.WalkDir(os.DirFS(dir), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: "./" + name, Mode: 0600, Size: int64(len(data))}); err != nil {
			return err
		}
		_, err = tw.Write(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err = gz.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "export.tar.gz")
	write(t, path, b.Bytes())
	return path
}

func readExport(t *testing.T, path string) *Export {
	t.Helper()
	e, err := Read(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	return e
}
func disk(t *testing.T) *blob.Disk {
	t.Helper()
	d, err := blob.NewDisk(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}
func scalar[T any](t *testing.T, db *store.DB, q string, args ...any) T {
	t.Helper()
	var v T
	if err := db.QueryRowContext(t.Context(), q, args...).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}
func resolve(t *testing.T, db *store.DB, kind, id string) string {
	t.Helper()
	return scalar[string](t, db, "SELECT new_id FROM legacy_ids WHERE kind=? AND legacy_id=?", kind, id)
}

func TestImport(t *testing.T) {
	f := generate(t)
	e := readExport(t, archive(t, f.dir))
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := t.Context()
		backend := disk(t)
		_, err := db.ExecContext(ctx, "INSERT INTO organizations(id,name,slug,created_at) VALUES('target','Existing','existing',?)", store.Now())
		if err != nil {
			t.Fatal(err)
		}
		opts := Options{DryRun: true, TrustEmails: true, Backend: "disk", OrgMap: map[string]string{"b": "target"}, InviteBaseURL: "https://sign.example.org"}
		preview, err := e.Apply(ctx, db, nil, opts)
		if err != nil {
			t.Fatal(err)
		}
		if preview.Planned["invite"] != 1 || preview.Planned["user"] != 1 || preview.Planned["unfinished_voided"] != 1 {
			t.Fatal(preview)
		}
		for _, table := range []string{"legacy_ids", "blobs", "users", "invites", "mail_outbox", "envelopes", "webhook_endpoints"} {
			if scalar[int](t, db, "SELECT COUNT(*) FROM "+table) != 0 {
				t.Fatal(table + " changed during preview")
			}
		}
		opts.DryRun = false
		result, err := e.Apply(ctx, db, backend, opts)
		if err != nil || !reflect.DeepEqual(result.Created, preview.Planned) {
			t.Fatal(result, err)
		}
		if resolve(t, db, "organization", "b") != "target" {
			t.Fatal("organization mapping")
		}
		id := resolve(t, db, "envelope", "sr_completed")
		org := resolve(t, db, "organization", "a")
		user := resolve(t, db, "user", "shared")
		if scalar[string](t, db, "SELECT subject FROM identities WHERE user_id=? AND issuer='visisign'", user) != user || scalar[int](t, db, "SELECT count(*) FROM memberships WHERE user_id=?", user) != 2 {
			t.Fatal("built-in identity or memberships")
		}
		if scalar[int](t, db, "SELECT count(*) FROM invites WHERE token_hash IS NULL AND role='admin' AND accepted_at IS NULL") != 1 || scalar[int](t, db, "SELECT count(*) FROM mail_outbox") != 1 {
			t.Fatal("invite delivery")
		}
		// Deliver through the account hook, then confirm through the HTTP handler.
		cfg := config.Default()
		cfg.BaseURL = opts.InviteBaseURL
		accounts, err := auth.New(ctx, &cfg, db, auth.Options{})
		if err != nil {
			t.Fatal(err)
		}
		defer accounts.Close()
		mux := http.NewServeMux()
		accounts.Routes(mux)
		msg := scalar[string](t, db, "SELECT body_text FROM mail_outbox")
		if strings.Contains(msg, "?token=") {
			t.Fatal("stored invite contains bearer")
		}
		transport := mail.NewMemoryTransport()
		email := scalar[string](t, db, "SELECT to_addr FROM mail_outbox")
		err = accounts.DeliveryTransport(transport).Send(ctx, mail.Message{Kind: mail.KindInvite, To: mail.Address{Email: email}, Subject: "Invite", Text: msg})
		if err != nil || transport.Count() != 1 {
			t.Fatalf("invite delivery failed: %v", err)
		}
		claim := regexp.MustCompile(`https://sign\.example\.org/auth/invite\?token=[A-Za-z0-9_-]{43}`).FindString(transport.Sent()[0].Text)
		if claim == "" {
			t.Fatal("invite email missing claim link")
		}
		accepted := httptest.NewRecorder()
		confirm := httptest.NewRequest("POST", claim, nil)
		confirm.Header.Set("Origin", cfg.BaseURL)
		mux.ServeHTTP(accepted, confirm)
		if accepted.Code != http.StatusSeeOther || accepted.Header().Get("Location") != "/" || scalar[int](t, db, "SELECT count(*) FROM invites WHERE accepted_by IS NOT NULL") != 1 {
			t.Fatal("emailed invite did not grant membership")
		}
		for _, status := range []string{"completed", "draft", "declined", "voided", "expired"} {
			if scalar[string](t, db, "SELECT status FROM envelopes WHERE id=?", resolve(t, db, "envelope", "sr_"+status)) != status {
				t.Fatal(status)
			}
		}
		void := resolve(t, db, "envelope", "sr_sent")
		if scalar[string](t, db, "SELECT void_reason FROM envelopes WHERE id=? AND status='voided' AND voided_at IS NOT NULL", void) != "imported unfinished" || scalar[int](t, db, "SELECT count(*) FROM signer_links") != 0 {
			t.Fatal("unfinished envelope")
		}
		if scalar[string](t, db, "SELECT value FROM fields WHERE envelope_id=? AND signer_id=? AND mapping_key='initial'", id, resolve(t, db, "signer", "sig_one")) != "A" {
			t.Fatal("field")
		}
		if scalar[string](t, db, "SELECT f.default_value FROM template_fields f JOIN template_roles r ON r.id=f.role_id WHERE f.template_id=? AND r.name='Purchaser'", resolve(t, db, "template", "tmpl_one")) != "default" {
			t.Fatal("template")
		}
		files, err := finalize.New(db, backend, config.Config{}).Files(ctx, actor.Actor{OrgID: org, UserID: user, Via: actor.ViaSession}, id)
		if err != nil {
			t.Fatal(err)
		}
		for kind, file := range map[string]finalize.File{"signed": files.Signed, "certificate": files.Certificate} {
			data, err := file.Bytes(ctx)
			if err != nil || !bytes.Equal(data, f.pdf[kind]) || file.SHA256 != digest(data) {
				t.Fatal(kind, err)
			}
		}
		events, err := audit.NewSQLStore(db).List(ctx, id)
		if err != nil || len(events) != 1 || events[0].Action != "envelope.imported" || audit.Verify(events) != nil {
			t.Fatal("chain", err)
		}
		m := events[0].Metadata
		if m["source"] != "test-archive" || m["legacy_id"] != "sr_completed" || m["exported_at"] != "2020-02-03T01:00:00Z" {
			t.Fatal("audit provenance")
		}
		hashes := m["file_hashes"].(map[string]any)
		for kind, data := range f.pdf {
			if hashes[kind+".pdf"] != digest(data) {
				t.Fatal(kind + " evidence digest")
			}
		}
		legacy, err := blob.ReadAll(ctx, backend, m["legacy_audit_key"].(string), m["legacy_audit_sha256"].(string))
		if err != nil || !bytes.Contains(legacy, []byte("9007199254740993")) {
			t.Fatal("legacy attachment", err)
		}
		obs := m["signer_observations"].([]any)[0].(map[string]any)
		if obs["ip"] != "192.0.2.1" || obs["user_agent"] != "example" {
			t.Fatal("missing signer observations")
		}
		original := scalar[string](t, db, `SELECT v.blob_key FROM document_versions v JOIN envelopes e ON e.document_version_id=v.id WHERE e.id=?`, id)
		data, err := blob.ReadAll(ctx, backend, original, digest(f.pdf["original"]))
		if err != nil || !bytes.Equal(data, f.pdf["original"]) {
			t.Fatal("original bytes", err)
		}
		for _, key := range []string{original, m["legacy_audit_key"].(string), scalar[string](t, db, "SELECT blob_key FROM finished_files WHERE envelope_id=? AND filename='signed.pdf'", id), scalar[string](t, db, "SELECT blob_key FROM finished_files WHERE envelope_id=? AND filename='certificate.pdf'", id)} {
			if !errors.Is(backend.Delete(ctx, key), blob.ErrLocked) || scalar[int](t, db, "SELECT count(*) FROM blobs WHERE key=? AND locked_at IS NOT NULL", key) != 1 {
				t.Fatal("unlocked object")
			}
		}
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("Authorization", "Bearer "+f.token)
		res := httptest.NewRecorder()
		apikey.New(db).RequireAPIKey(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			a, _ := actor.From(r.Context())
			if a.OrgID != org {
				t.Fatal("wrong API key org")
			}
			w.WriteHeader(204)
		})).ServeHTTP(res, req)
		if res.Code != 204 {
			t.Fatal("legacy API key", res.Code)
		}
		if scalar[string](t, db, "SELECT secret FROM webhook_endpoints WHERE org_id='target'") != f.secret {
			t.Fatal("webhook secret changed")
		}
		before := scalar[int](t, db, "SELECT count(*) FROM legacy_ids")
		again, err := e.Apply(ctx, db, backend, opts)
		if err != nil || len(again.Created) != 0 || again.Skipped["envelope"] != 6 || scalar[int](t, db, "SELECT count(*) FROM legacy_ids") != before || scalar[int](t, db, "SELECT count(*) FROM blobs") != preview.Planned["blob"] {
			t.Fatal("second run", again, err)
		}
	})
}

func TestInvitesWithoutTrust(t *testing.T) {
	e := readExport(t, generate(t).dir)
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		opts := Options{Backend: "disk"}
		r, err := e.Apply(t.Context(), db, disk(t), opts)
		if err != nil || r.Created["invite"] != 3 || scalar[int](t, db, "SELECT count(*) FROM identities") != 0 || scalar[int](t, db, "SELECT count(*) FROM memberships") != 0 || scalar[int](t, db, "SELECT count(*) FROM invites WHERE token_hash IS NULL AND accepted_at IS NULL") != 3 {
			t.Fatal(r, err)
		}
		opts.TrustEmails = true
		r, err = e.Apply(t.Context(), db, disk(t), opts)
		if err != nil || len(r.Created) != 0 {
			t.Fatal("rerun must preserve pending claims", r, err)
		}
	})
}

func TestRejectedBeforeDestination(t *testing.T) {
	f := generate(t)
	f.manifest.Files["users.jsonl"] = strings.Repeat("0", 64)
	f.manifestFile(t)
	write(t, filepath.Join(f.dir, "files", digest(f.pdf["original"])+".pdf"), []byte("tampered"))
	// A second malformed stream must be diagnosed without printing sensitive webhook values.
	write(t, filepath.Join(f.dir, "webhooks.jsonl"), []byte(fmt.Sprintf("{\"secret\":%q,\"bad\":true}\n", f.secret)))
	for _, path := range []string{f.dir, archive(t, f.dir)} {
		x, err := Read(t.Context(), path)
		if x != nil || err == nil || !strings.Contains(err.Error(), "users.jsonl") || !strings.Contains(err.Error(), "content does not match its name") || !strings.Contains(err.Error(), "webhooks.jsonl line 1") || strings.Contains(err.Error(), f.secret) {
			t.Fatal("incomplete or unsafe diagnostics", err)
		}
	}
}

type failLock struct {
	blob.Store
	n int
}

func (f *failLock) Lock(ctx context.Context, key string) error {
	f.n++
	if f.n == 2 {
		return errors.New("injected failure")
	}
	return f.Store.Lock(ctx, key)
}

type lostUploadReply struct{ blob.Store }

func (s lostUploadReply) Put(ctx context.Context, key string, r io.Reader, mime string) (blob.Info, error) {
	if _, err := s.Store.Put(ctx, key, r, mime); err != nil {
		return blob.Info{}, err
	}
	return blob.Info{}, errors.New("connection closed after upload")
}

func TestUnreferencedReport(t *testing.T) {
	e := readExport(t, generate(t).dir)
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		b := &failLock{Store: disk(t)}
		opts := Options{Backend: "disk"}
		unknown, err := e.Apply(t.Context(), db, lostUploadReply{b.Store}, opts)
		if err == nil || len(unknown.Unconfirmed) != 1 || len(unknown.Unreferenced) != 0 || scalar[int](t, db, "SELECT count(*) FROM blobs") != 0 {
			t.Fatal("ambiguous upload", unknown, err)
		}
		r, err := e.Apply(t.Context(), db, b, opts)
		if err == nil || len(r.Unreferenced) != 2 || len(r.Created) != 0 || scalar[int](t, db, "SELECT count(*) FROM organizations") != 0 || scalar[int](t, db, "SELECT count(*) FROM blobs") != 0 {
			t.Fatal(r, err)
		}
		rc, err := b.Get(t.Context(), r.Unreferenced[0], e.envelopes[0].Documents.Original.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(io.Discard, rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		retry, err := e.Apply(t.Context(), db, b, opts)
		if err != nil || retry.Created["organization"] != 2 {
			t.Fatal(retry, err)
		}
	})
}

func TestResumeAfterOrganizationRollback(t *testing.T) {
	e := readExport(t, generate(t).dir)
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := t.Context()
		backend := disk(t)
		exec := func(statement string, args ...any) {
			t.Helper()
			if _, err := db.ExecContext(ctx, statement, args...); err != nil {
				t.Fatal(err)
			}
		}
		// Inject a constraint failure into the last operation of the second organisation.
		exec("INSERT INTO organizations(id,name,slug,created_at) VALUES('seed','Seed','seed',?)", store.Now())
		exec("INSERT INTO webhook_endpoints(org_id,url,events,secret,created_at) VALUES('seed',?,'[]','seed',?)", e.hooks[0].URL, store.Now())
		exec("CREATE UNIQUE INDEX test_endpoint_collision ON webhook_endpoints(url)")
		opts := Options{Backend: "disk", TrustEmails: true}
		result, err := e.Apply(ctx, db, backend, opts)
		if err == nil || result.Created["organization"] != 1 || len(result.Unreferenced) != 3 || strings.Contains(err.Error(), e.hooks[0].Secret) {
			t.Fatal(result, "expected rollback of second organization")
		}
		for _, key := range result.Unreferenced {
			if scalar[int](t, db, "SELECT count(*) FROM blobs WHERE key=?", key) != 0 {
				t.Fatal("failed transaction registered an object")
			}
		}
		if scalar[int](t, db, "SELECT count(*) FROM templates") != 0 || scalar[int](t, db, "SELECT count(*) FROM memberships") != 1 || scalar[int](t, db, "SELECT count(*) FROM organizations WHERE slug='b'") != 0 {
			t.Fatal("partial organization")
		}
		exec("DROP INDEX test_endpoint_collision")
		retry, err := e.Apply(ctx, db, backend, opts)
		if err != nil || retry.Created["organization"] != 1 || retry.Created["envelope"] != 1 || retry.Skipped["envelope"] != 5 || scalar[int](t, db, "SELECT count(*) FROM blobs") != result.Planned["blob"] {
			t.Fatal(retry, err)
		}
	})
}

func TestArchiveInventory(t *testing.T) {
	for _, tc := range []struct {
		name    string
		entries []tar.Header
	}{
		{"parent path", []tar.Header{{Name: "../manifest.json"}}},
		{"absolute path", []tar.Header{{Name: "/manifest.json"}}},
		{"link", []tar.Header{{Name: "manifest.json", Typeflag: tar.TypeSymlink, Linkname: "elsewhere"}}},
		{"duplicate", []tar.Header{{Name: "manifest.json"}, {Name: "./manifest.json"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var archive bytes.Buffer
			gz := gzip.NewWriter(&archive)
			tw := tar.NewWriter(gz)
			for i := range tc.entries {
				if err := tw.WriteHeader(&tc.entries[i]); err != nil {
					t.Fatal(err)
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			if err := gz.Close(); err != nil {
				t.Fatal(err)
			}
			name := filepath.Join(t.TempDir(), "bad.tar.gz")
			write(t, name, archive.Bytes())
			x, err := Read(t.Context(), name)
			if err == nil || x != nil || strings.Contains(err.Error(), "missing manifest") {
				t.Fatal("unsafe entry accepted", err)
			}
		})
	}
}

func TestPublishedSchema(t *testing.T) {
	doc, err := os.ReadFile("../../docs/import.md")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(doc, schema) {
		t.Fatal("exporter documentation must include the exact schema used by the importer")
	}
}

func TestPreflightConflicts(t *testing.T) {
	f := generate(t)
	e := readExport(t, f.dir)
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := t.Context()
		if _, err := db.ExecContext(ctx, "INSERT INTO organizations(id,name,slug,created_at) VALUES('other','Other','a',?)", store.Now()); err != nil {
			t.Fatal(err)
		}
		for _, dry := range []bool{true, false} {
			opts := Options{DryRun: dry, Backend: "disk", OrgMap: map[string]string{"b": "missing"}}
			r, err := e.Apply(ctx, db, nil, opts)
			if err == nil || !strings.Contains(err.Error(), "slug in use") || !strings.Contains(err.Error(), "destination missing") || len(r.Created) != 0 || scalar[int](t, db, "SELECT count(*) FROM blobs") != 0 || scalar[int](t, db, "SELECT count(*) FROM legacy_ids") != 0 {
				t.Fatal(r, err)
			}
		}
	})
}

func TestSharedEmailDoesNotMergeIdentities(t *testing.T) {
	f := generate(t)
	// Separate historical people in different organisations may share a mailbox.
	data := []byte(`{"id":"u1","email":"shared@example.org","name":"One","email_verified":true,"created_at":"2020-01-01T00:00:00Z","memberships":[{"org_id":"a","role":"owner"}]}
{"id":"u2","email":"SHARED@example.org","name":"Two","email_verified":true,"created_at":"2020-01-01T00:00:00Z","memberships":[{"org_id":"b","role":"member"}]}
`)
	write(t, filepath.Join(f.dir, "users.jsonl"), data)
	f.manifest.Files["users.jsonl"] = digest(data)
	for _, s := range []string{"envelopes", "api_keys", "audit", "templates", "webhooks"} {
		write(t, filepath.Join(f.dir, s+".jsonl"), nil)
		f.manifest.Files[s+".jsonl"] = digest(nil)
		f.manifest.Counts[s] = 0
	}
	f.manifestFile(t)
	e := readExport(t, f.dir)
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		r, err := e.Apply(t.Context(), db, nil, Options{DryRun: true, TrustEmails: true})
		if err == nil || !strings.Contains(err.Error(), "same email") || len(r.Created) != 0 {
			t.Fatal("ambiguous login accepted", err)
		}
		r, err = e.Apply(t.Context(), db, disk(t), Options{Backend: "disk"})
		if err != nil || r.Created["invite"] != 2 || scalar[int](t, db, "SELECT count(*) FROM users") != 0 || resolve(t, db, "invite", "a:u1") == resolve(t, db, "invite", "b:u2") {
			t.Fatal("distinct invite identities", r, err)
		}
	})
}
