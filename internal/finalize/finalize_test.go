package finalize

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/certificate"
	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
	"github.com/go-pdf/fpdf"
)

type fixture struct {
	t        *testing.T
	db       *store.DB
	disk     *blob.Disk
	dir, id  string
	original []byte
	env      *envelope.Service
	service  *Service
	mux      *http.ServeMux
	signers  []envelope.Signer
}

func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) request(method, path, ct string, body []byte, org string, want int) []byte {
	f.t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", ct)
	if org != "" {
		req = req.WithContext(actor.With(f.t.Context(), actor.Actor{UserID: "sender", OrgID: org, Via: actor.ViaSession}))
	}
	res := httptest.NewRecorder()
	f.mux.ServeHTTP(res, req)
	if res.Code != want {
		f.t.Fatalf("%s %s: %d: %.200s", method, path, res.Code, res.Body.Bytes())
	}
	return res.Body.Bytes()
}

func newFixture(t *testing.T, db *store.DB, cfg config.Config) *fixture {
	t.Helper()
	return fixtureWithUpload(t, db, cfg, false)
}

func fixtureWithUpload(t *testing.T, db *store.DB, cfg config.Config, damaged bool) *fixture {
	t.Helper()
	f := &fixture{t: t, db: db, dir: t.TempDir(), mux: http.NewServeMux()}
	var err error
	f.disk, err = blob.NewDisk(f.dir)
	requireOK(t, err)
	f.env = envelope.New(db, blob.Tracked(f.disk, "disk", store.BlobRegistry{DB: db}))
	f.service = New(db, f.disk, cfg)
	f.env.Routes(f.mux)
	f.service.Routes(f.mux)
	ctx := t.Context()
	_, err = db.ExecContext(ctx, "INSERT INTO organizations (id,name,slug,created_at) VALUES ('org','Org','org',?)", store.Now())
	requireOK(t, err)
	_, err = db.ExecContext(ctx, "INSERT INTO users (id,display_name,email,created_at) VALUES ('sender','Sender','sender@example.test',?)", store.Now())
	requireOK(t, err)

	p := fpdf.New("P", "pt", "Letter", "")
	p.AddPage()
	p.SetFont("Helvetica", "", 12)
	p.Text(45, 45, "Original pinned agreement")
	var pdf, body bytes.Buffer
	requireOK(t, p.Output(&pdf))
	f.original = pdf.Bytes()
	if damaged {
		i := bytes.LastIndex(f.original, []byte("startxref"))
		f.original = append(f.original[:i], []byte("startxref\n12\n%%EOF\n")...)
	}
	m := multipart.NewWriter(&body)
	part, err := m.CreateFormFile("file", "Agreement.pdf")
	requireOK(t, err)
	_, err = part.Write(f.original)
	requireOK(t, err)
	requireOK(t, m.Close())
	var result struct {
		Envelope struct {
			ID         string
			Signers    []envelope.Signer
			DocumentID string `json:"document_id"`
			VersionID  string `json:"document_version_id"`
		}
	}
	out := f.request("POST", "/api/envelopes", m.FormDataContentType(), body.Bytes(), "org", 201)
	requireOK(t, json.Unmarshal(out, &result))
	path := "/api/envelopes/" + result.Envelope.ID
	f.id = strings.TrimPrefix(result.Envelope.ID, "sr_")
	var fields []envelope.Placement
	for i, kind := range []string{"signature", "initials", "date", "text", "checkbox", "signature"} {
		owner := "one"
		if i == 5 {
			owner = "two"
		}
		fields = append(fields, envelope.Placement{ID: kind + owner, SignerID: owner, Type: kind, Page: 1, X: 0.1, Y: 0.1 * float64(i+1), Width: 0.5, Height: 0.08, Required: true})
	}
	patch, err := json.Marshal(map[string]any{"signers": []map[string]any{{"id": "one", "name": "Alice Buyer", "email": "alice@example.test", "order": 1}, {"id": "two", "name": "Bob Seller", "email": "bob@example.test", "order": 2}}, "fields": fields})
	requireOK(t, err)
	f.request("PATCH", path, "application/json", patch, "org", 200)
	out = f.request("POST", path+"/send", "application/json", []byte("{}"), "org", 200)
	requireOK(t, json.Unmarshal(out, &result))
	f.signers = result.Envelope.Signers
	// A newer version with an unavailable blob must never affect this envelope.
	_, err = db.ExecContext(ctx, `INSERT INTO document_versions (id,document_id,blob_key,sha256,page_count,page_sizes,created_at)
		SELECT ?,document_id,'unavailable-new-version',sha256,1,'[]',? FROM document_versions WHERE id=?`, store.NewID(), store.Now(), result.Envelope.VersionID)
	requireOK(t, err)
	return f
}

func (f *fixture) sign(i int) {
	t := f.t
	t.Helper()
	ctx := t.Context()
	s := f.signers[i]
	id := strings.TrimPrefix(s.ID, "sig_")
	requireOK(t, f.env.MarkViewed(ctx, f.id, id))
	consent := "I accept this agreement."
	_, err := audit.Append(ctx, audit.NewSQLStore(f.db), f.id, audit.Event{Action: audit.ActionSignerConsent, Actor: audit.Actor{Kind: audit.ActorSigner, ID: id}, IP: "192.0.2.34", UserAgent: "Example Browser", Metadata: map[string]any{"consent_text_sha256": digest([]byte(consent))}})
	requireOK(t, err)
	fields, err := f.env.FieldsForSigner(ctx, f.id, id)
	requireOK(t, err)
	var b bytes.Buffer
	im := image.NewRGBA(image.Rect(0, 0, 4, 4))
	im.Set(1, 1, color.Black)
	requireOK(t, png.Encode(&b, im))
	url := "data:image/png;base64," + base64.StdEncoding.EncodeToString(b.Bytes())
	var vals []envelope.Submission
	for _, field := range fields {
		v := envelope.Submission{ID: field.ID}
		switch field.Type {
		case "signature", "initials":
			v.SignatureDataURL = &url
		case "date":
			v.Value = "2026-12-13"
		case "text":
			v.Value = "Agreed on all terms"
		case "checkbox":
			v.Value = "true"
		}
		vals = append(vals, v)
	}
	requireOK(t, f.env.FillFields(ctx, f.id, id, vals))
	requireOK(t, f.env.MarkSigned(ctx, f.id, id, consent))
}

func (f *fixture) job() jobs.Job {
	f.t.Helper()
	var j jobs.Job
	var payload string
	err := f.db.QueryRowContext(f.t.Context(), "SELECT id,kind,payload FROM jobs WHERE kind=?", JobKind).Scan(&j.ID, &j.Kind, &payload)
	requireOK(f.t, err)
	j.Payload = []byte(payload)
	return j
}
func count(t *testing.T, db *store.DB, q string, want int, args ...any) {
	t.Helper()
	var n int
	requireOK(t, db.QueryRowContext(t.Context(), q, args...).Scan(&n))
	if n != want {
		t.Fatalf("%s: got %d, want %d", q, n, want)
	}
}
func (f *fixture) download(name, org string, want int) []byte {
	f.t.Helper()
	return f.request("GET", "/api/envelopes/sr_"+f.id+"/"+name, "", nil, org, want)
}
func pdfTool(t *testing.T, tool string, pdf []byte, args ...string) string {
	t.Helper()
	path, err := exec.LookPath(tool)
	if err != nil {
		t.Skip(tool + " is unavailable")
	}
	cmd := exec.CommandContext(t.Context(), path, args...)
	cmd.Stdin = bytes.NewReader(pdf)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v: %s", tool, err, out)
	}
	return string(out)
}

func TestConcurrentFinalize(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := t.Context()
		f := newFixture(t, db, config.Default())
		f.sign(0)
		count(t, db, "SELECT COUNT(*) FROM jobs WHERE kind=?", 0, JobKind)
		f.download("signed.pdf", "org", 404)
		f.sign(1)
		count(t, db, "SELECT COUNT(*) FROM jobs WHERE kind=?", 1, JobKind)
		j := f.job()
		trail, err := audit.NewSQLStore(db).List(ctx, f.id)
		requireOK(t, err)
		head, err := audit.Head(trail)
		requireOK(t, err)
		// Independent service instances contend for the same database lock.
		start := make(chan struct{})
		results := make(chan error, 4)
		for range 4 {
			go func() { <-start; results <- New(db, f.disk, config.Default()).handle(ctx, j) }()
		}
		close(start)
		for range 4 {
			requireOK(t, <-results)
		}
		requireOK(t, f.service.handle(ctx, j))
		count(t, db, "SELECT count(*) FROM envelopes WHERE id=? AND status='completed' AND completed_at IS NOT NULL", 1, f.id)
		count(t, db, "SELECT count(*) FROM finished_files", 2)
		count(t, db, "SELECT count(*) FROM blobs WHERE key LIKE 'finished/%' AND locked_at IS NOT NULL", 2)
		count(t, db, "SELECT count(*) FROM finalize_pending", 0)
		signed := f.download("signed.pdf", "org", 200)
		cert := f.download("certificate.pdf", "org", 200)
		if !bytes.HasPrefix(signed, f.original) || len(signed) <= len(f.original) {
			t.Fatal("original PDF prefix changed or no revision appended")
		}
		events, err := audit.NewSQLStore(db).List(ctx, f.id)
		requireOK(t, err)
		requireOK(t, audit.Verify(events))
		last := events[len(events)-1]
		if len(events) != len(trail)+1 || last.Action != audit.ActionEnvelopeFinalized || last.PrevHash != head.Hash || last.Metadata["signed_pdf_sha256"] != digest(signed) || last.Metadata["certificate_sha256"] != digest(cert) {
			t.Fatal("final audit evidence differs from published files")
		}
		t.Run("qpdf", func(t *testing.T) {
			for _, pdf := range [][]byte{signed, cert} {
				path := filepath.Join(t.TempDir(), "input.pdf")
				requireOK(t, os.WriteFile(path, pdf, 0600))
				pdfTool(t, "qpdf", nil, "--check", path)
			}
		})
		t.Run("certificate_text", func(t *testing.T) {
			text := strings.Join(strings.Fields(pdfTool(t, "pdftotext", cert, "-", "-")), " ")
			if strings.Contains(text, "repaired at upload") {
				t.Fatal("repair statement on a sound upload")
			}
			for _, s := range []string{"Alice Buyer", "Bob Seller", "192.0.2.34", "Example Browser", "I accept this agreement."} {
				if !strings.Contains(text, s) {
					t.Errorf("missing %q in certificate", s)
				}
			}
			compact := strings.Join(strings.Fields(text), "")
			for _, s := range []string{digest(signed), digest(f.original), head.Hash.String()} {
				if !strings.Contains(compact, s) {
					t.Errorf("missing certificate hash %s", s)
				}
			}
			for _, e := range trail {
				if !strings.Contains(compact, e.ID) {
					t.Errorf("missing audit event %d (%s)", e.Seq, e.Action)
				}
			}
			stamp := pdfTool(t, "pdftotext", signed, "-", "-")
			for _, v := range []string{"13 December 2026", "Agreed on all terms"} {
				if !strings.Contains(stamp, v) {
					t.Errorf("missing stamped %q", v)
				}
			}
		})
		count(t, db, "SELECT count(*) FROM mail_outbox WHERE kind='all_completed'", 3)
		count(t, db, "SELECT count(*) FROM jobs WHERE kind=?", 3, mail.JobKindSend)
		for _, addr := range []string{"sender@example.test", "alice@example.test", "bob@example.test"} {
			var mid string
			requireOK(t, db.QueryRowContext(ctx, "SELECT id FROM mail_outbox WHERE to_addr=?", addr).Scan(&mid))
			msg, err := mail.Get(ctx, db, mid)
			requireOK(t, err)
			if len(msg.Attachments) != 2 || msg.Attachments[0].SHA256 != digest(signed) || msg.Attachments[1].SHA256 != digest(cert) {
				t.Fatal("missing finished attachments")
			}
		}
		count(t, db, "SELECT count(*) FROM webhook_events", 1)
		var payload []byte
		requireOK(t, db.QueryRowContext(ctx, "SELECT payload FROM webhook_events WHERE org_id='org' AND envelope_id=? AND event_type='signature_request.completed'", f.id).Scan(&payload))
		var event struct {
			Event   struct{ Type string }
			Request struct {
				ID, Status string
				SHA        string `json:"signed_document_sha256"`
			} `json:"signature_request"`
		}
		requireOK(t, json.Unmarshal(payload, &event))
		if event.Event.Type != "signature_request.completed" || event.Request.ID != "sr_"+f.id || event.Request.SHA != digest(signed) || event.Request.Status != "completed" {
			t.Fatal("invalid webhook payload")
		}
		for _, file := range []struct {
			name string
			data []byte
		}{{"signed.pdf", signed}, {"certificate.pdf", cert}} {
			f.download(file.name, "elsewhere", 404)
			f.download(file.name, "", 401)
			var key, sha string
			requireOK(t, db.QueryRowContext(ctx, "SELECT blob_key,sha256 FROM finished_files WHERE envelope_id=? AND filename=?", f.id, file.name).Scan(&key, &sha))
			if sha != digest(file.data) || !strings.HasPrefix(key, "finished/org/"+f.id+"/") {
				t.Fatal("incorrect finished file record")
			}
			if err := f.disk.Delete(ctx, key); !errors.Is(err, blob.ErrLocked) {
				t.Fatal("file deletable", err)
			}
			path := filepath.Join(f.dir, key)
			requireOK(t, os.Chmod(path, 0600))
			requireOK(t, os.WriteFile(path, []byte("damaged"), 0600))
			body := f.download(file.name, "org", 500)
			if !bytes.Contains(body, []byte(`"code":"integrity_error"`)) {
				t.Fatal("expected integrity error")
			}
			requireOK(t, f.service.handle(ctx, j))
			if b, err := os.ReadFile(path); err != nil || string(b) != "damaged" {
				t.Fatal("worker rewrote completed file", err)
			}
		}
	})
}

// Inject an interruption after the signed PDF is locked, before the certificate is published.
type failCertificateLock struct{ blob.Store }

func (s failCertificateLock) Lock(ctx context.Context, key string) error {
	if strings.HasSuffix(key, "/certificate.pdf") {
		return errors.New("certificate lock unavailable")
	}
	return s.Store.Lock(ctx, key)
}

func TestResumePublication(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := newFixture(t, db, config.Default())
		f.sign(0)
		f.sign(1)
		j := f.job()
		f.service.backend = failCertificateLock{f.disk}
		if err := f.service.handle(t.Context(), j); err == nil {
			t.Fatal("expected lock failure")
		}
		count(t, db, "SELECT count(*) FROM finalize_pending", 1)
		count(t, db, "SELECT count(*) FROM finished_files", 0)
		count(t, db, "SELECT count(*) FROM envelopes WHERE status='completed'", 0)
		count(t, db, "SELECT count(*) FROM mail_outbox", 0)
		count(t, db, "SELECT count(*) FROM webhook_events", 0)
		f.download("signed.pdf", "org", 404)
		cfg := config.Default()
		cfg.Seal = config.Seal{Cert: "missing.pem", Key: "missing.key", Level: "B-B"}
		if err := New(db, f.disk, cfg).handle(t.Context(), j); err == nil {
			t.Fatal("published an unsealed staged PDF after enabling sealing")
		}
		f.download("signed.pdf", "org", 404)
		f.service.backend = f.disk
		requireOK(t, f.service.handle(t.Context(), j))
		paths, err := filepath.Glob(filepath.Join(f.dir, "finished", "org", f.id, "*", "*.pdf"))
		requireOK(t, err)
		if len(paths) != 2 {
			t.Errorf("retry produced %d files", len(paths))
		}
	})
}

func TestTamperedPinnedOriginal(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := newFixture(t, db, config.Default())
		f.sign(0)
		f.sign(1)
		var key string
		requireOK(t, db.QueryRowContext(t.Context(), "SELECT blob_key FROM document_versions WHERE sha256=? AND blob_key <> 'unavailable-new-version'", digest(f.original)).Scan(&key))
		path := filepath.Join(f.dir, key)
		requireOK(t, os.Chmod(path, 0600))
		requireOK(t, os.WriteFile(path, []byte("tampered"), 0600))
		if err := f.service.handle(t.Context(), f.job()); !errors.Is(err, blob.ErrIntegrity) {
			t.Fatal("expected integrity failure", err)
		}
		var done sql.NullTime
		requireOK(t, db.QueryRowContext(t.Context(), "SELECT completed_at FROM envelopes WHERE id=?", f.id).Scan(&done))
		if done.Valid {
			t.Fatal("completed after integrity failure")
		}
		count(t, db, "SELECT count(*) FROM finalize_pending", 0)
	})
}

func TestCompletionMailSizeCap(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := newFixture(t, db, config.Default())
		for _, tc := range []struct {
			title       string
			size        int64
			attachments int
		}{
			{"Document fits", mail.DefaultMaxAttachmentBytes, 1},
			{"Document exceeds cap", mail.DefaultMaxAttachmentBytes + 1, 0},
		} {
			d := certificate.Data{EnvelopeID: f.id, DocumentTitle: tc.title, CompletedAt: store.Now(), Sender: certificate.Sender{Email: "sender@example.test"}}
			files := []mail.BlobAttachment{{BlobKey: "document", Filename: "signed.pdf", Size: tc.size}, {BlobKey: "certificate", Filename: "certificate.pdf", Size: 1}}
			requireOK(t, db.InTx(t.Context(), func(tx *store.Tx) error { return f.service.notify(t.Context(), tx, "org", d, files[0], files[1]) }))
			var mid string
			requireOK(t, db.QueryRowContext(t.Context(), "SELECT id FROM mail_outbox WHERE subject=?", "Completed: "+tc.title).Scan(&mid))
			msg, err := mail.Get(t.Context(), db, mid)
			requireOK(t, err)
			if len(msg.Attachments) != tc.attachments || tc.attachments == 1 && msg.Attachments[0].Filename != "signed.pdf" {
				t.Fatalf("wrong attachments for %s", tc.title)
			}
			for _, name := range []string{"signed.pdf", "certificate.pdf"} {
				url := "http://localhost:8080/api/envelopes/sr_" + f.id + "/" + name
				if !strings.Contains(msg.BodyText, url) || !strings.Contains(msg.BodyHTML, url) {
					t.Fatalf("missing link for %s", name)
				}
			}
		}
	})
}

func TestCertificateDescribesUploadRepair(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := fixtureWithUpload(t, db, config.Default(), true)
		var repaired string
		requireOK(t, db.QueryRowContext(t.Context(), `SELECT v.sha256 FROM envelopes e
			JOIN document_versions v ON v.id=e.document_version_id WHERE e.id=?`, f.id).Scan(&repaired))
		if repaired == digest(f.original) {
			t.Fatal("expected a repaired PDF")
		}
		f.sign(0)
		f.sign(1)
		requireOK(t, f.service.handle(t.Context(), f.job()))
		cert := f.download("certificate.pdf", "org", 200)
		text := strings.Join(strings.Fields(pdfTool(t, "pdftotext", cert, "-", "-")), "")
		for _, want := range []string{"TheoriginalPDFwasrepairedatupload.", digest(f.original), repaired, "rebuiltcross-referencetable"} {
			if !strings.Contains(text, want) {
				t.Errorf("certificate missing %q", want)
			}
		}
	})
}

func TestFieldDigestMismatch(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := newFixture(t, db, config.Default())
		f.sign(0)
		f.sign(1)
		_, err := db.ExecContext(t.Context(), "UPDATE fields SET value='Changed' WHERE envelope_id=? AND type='text'", f.id)
		requireOK(t, err)
		if err := f.service.handle(t.Context(), f.job()); err == nil || !strings.Contains(err.Error(), "field digest") {
			t.Fatalf("expected field digest error, got %v", err)
		}
		q := jobs.New(db, jobs.Options{PollInterval: 10 * time.Millisecond})
		requireOK(t, f.service.Register(q))
		requireOK(t, q.Start(t.Context()))
		t.Cleanup(func() { requireOK(t, q.Stop(context.Background())) })
		st := awaitJob(t, db, f.job().ID, func(st jobs.Status) bool { return st.DeadAt != nil })
		if st.Attempts != 1 || !strings.Contains(st.LastError, "field digest") {
			t.Fatalf("expected permanent integrity failure, got %+v", st)
		}
		count(t, db, "SELECT count(*) FROM finished_files", 0)
	})
}

func TestCertificateUsesCommittedConsentTime(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := newFixture(t, db, config.Default())
		f.sign(0)
		f.sign(1)
		ctx := t.Context()
		sid := strings.TrimPrefix(f.signers[0].ID, "sig_")
		accepted := store.Now().Add(-time.Minute).Truncate(time.Microsecond)
		_, err := db.ExecContext(ctx, "UPDATE signers SET consented_at=? WHERE id=?", accepted, sid)
		requireOK(t, err)
		_, err = audit.Append(ctx, audit.NewSQLStore(db), f.id, audit.Event{Action: audit.ActionSignerConsent, Actor: audit.Actor{Kind: audit.ActorSigner, ID: sid}, Metadata: map[string]any{"consent_sha256": digest([]byte("Different session"))}})
		requireOK(t, err)
		requireOK(t, db.InTx(ctx, func(tx *store.Tx) error {
			data, _, err := certificateData(ctx, tx, f.id, digest(f.original), store.Now())
			if err == nil && !data.Signers[0].ConsentAt.Equal(accepted) {
				t.Errorf("certificate consent time %v, want %v", data.Signers[0].ConsentAt, accepted)
			}
			return err
		}))
	})
}
