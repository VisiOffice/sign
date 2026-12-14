package finalize

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

// TestFiles: Files serves a completed envelope's files to its organisation only, checked
// against their recorded hashes.
func TestFiles(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := t.Context()
		f := newFixture(t, db, config.Default())
		session := actor.Actor{OrgID: "org", UserID: "sender", Via: actor.ViaSession}
		if _, err := f.service.Files(ctx, session, f.id); !errors.Is(err, store.ErrNotFound) {
			t.Fatal("files before completion", err)
		}
		f.sign(0)
		f.sign(1)
		requireOK(t, f.service.handle(ctx, f.job()))
		for _, a := range []actor.Actor{session, {OrgID: "org", KeyID: "key", Via: actor.ViaAPIKey}} {
			fs, err := f.service.Files(ctx, a, f.id)
			requireOK(t, err)
			signed, err := fs.Signed.Bytes(ctx)
			requireOK(t, err)
			cert, err := fs.Certificate.Bytes(ctx)
			requireOK(t, err)
			if fs.Signed.Name != SignedPDF || fs.Certificate.Name != CertificatePDF || digest(signed) != fs.Signed.SHA256 || digest(cert) != fs.Certificate.SHA256 ||
				!bytes.Equal(signed, f.download(SignedPDF, "org", 200)) || !bytes.HasPrefix(signed, f.original) {
				t.Fatal("wrong finished files")
			}
		}
		for _, a := range []actor.Actor{{OrgID: "elsewhere", UserID: "sender", Via: actor.ViaSession}, {OrgID: "org", Via: actor.ViaSession}, {}} {
			if _, err := f.service.Files(ctx, a, f.id); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("%+v read the files: %v", a, err)
			}
		}
		fs, err := f.service.Files(ctx, session, f.id)
		requireOK(t, err)
		damaged := fs.Certificate
		damaged.SHA256 = strings.Repeat("0", 64)
		if _, err := damaged.Bytes(ctx); !errors.Is(err, blob.ErrIntegrity) {
			t.Fatal("hash mismatch not detected", err)
		}
	})
}

var downloadLink = regexp.MustCompile(`/download/([A-Za-z0-9_-]{43})/(signed|certificate)\.pdf`)

// TestSignerDownloads: when the finished files are too large to attach, each signer's
// completion email carries a download link of their own that works without an account, serves
// only that envelope's finished files, and expires. The sender's links stay the app's.
func TestSignerDownloads(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := t.Context()
		f := newFixture(t, db, config.Default())
		f.service.PublicRoutes(f.mux)
		path := "/api/envelopes/sr_" + f.id + "/correct"
		f.request("POST", path, "application/json", []byte(`{"add_cc":[{"name":"Records Office","email":"records@example.test"}]}`), "org", 200)
		f.sign(0)
		f.sign(1)
		requireOK(t, f.service.handle(ctx, f.job()))
		signed := f.download(SignedPDF, "org", 200)
		cert := f.download(CertificatePDF, "org", 200)
		f.request("POST", path, "application/json", []byte(`{"message":"after completion"}`), "org", 409)
		var attachments string
		requireOK(t, db.QueryRowContext(ctx, "SELECT attachments FROM mail_outbox WHERE kind='all_completed' AND to_addr='records@example.test'").Scan(&attachments))
		var attached []mail.BlobAttachment
		requireOK(t, json.Unmarshal([]byte(attachments), &attached))
		if len(attached) != 2 || attached[0].Filename != SignedPDF || attached[1].Filename != CertificatePDF {
			t.Fatal("missing CC attachments")
		}
		// Files that fit are attached to every email, and a signer's carries no links.
		count(t, db, "SELECT count(*) FROM completion_downloads", 0)
		var text string
		requireOK(t, db.QueryRowContext(ctx, "SELECT body_text FROM mail_outbox WHERE to_addr='alice@example.test'").Scan(&text))
		if strings.Contains(text, "http") {
			t.Fatal("signer email links a download that needs a session")
		}

		// The same envelope's files, as if over the attachment cap.
		big := []mail.BlobAttachment{{BlobKey: "signed", Filename: SignedPDF, Size: mail.DefaultMaxAttachmentBytes + 1}, {BlobKey: "certificate", Filename: CertificatePDF, Size: 1}}
		requireOK(t, db.InTx(ctx, func(tx *store.Tx) error {
			d, _, err := certificateData(ctx, tx, f.id, digest(signed), store.Now())
			if err != nil {
				return err
			}
			if p := d.Signers[len(d.Signers)-1]; p.Status != "CC recipient" || p.Email != "records@example.test" || p.Name != "Records Office" || !p.SignedAt.IsZero() {
				t.Fatal("wrong CC certificate entry")
			}
			d.DocumentTitle = "Large agreement"
			return f.service.notify(ctx, tx, "org", d, big[0], big[1])
		}))
		count(t, db, "SELECT count(*) FROM completion_downloads WHERE envelope_id=? AND token_hash IS NULL", 3, f.id)

		memory := mail.NewMemoryTransport()
		outbox := mail.NewOutbox(db, f.service.DeliveryTransport(memory), mail.OutboxOptions{Blobs: blob.Tracked(f.disk, "disk", store.BlobRegistry{DB: db})})
		deliver := func(to string) mail.Message {
			t.Helper()
			var id string
			requireOK(t, db.QueryRowContext(ctx, "SELECT id FROM mail_outbox WHERE subject='Completed: Large agreement' AND to_addr=?", to).Scan(&id))
			payload, _ := json.Marshal(map[string]string{"outbox_id": id})
			requireOK(t, outbox.HandleSend(ctx, jobs.Job{Payload: payload, Attempt: 1, MaxAttempts: 3}))
			requireOK(t, db.QueryRowContext(ctx, "SELECT body_text FROM mail_outbox WHERE id=?", id).Scan(&text))
			if downloadLink.MatchString(text) {
				t.Fatal("the outbox holds a usable download link")
			}
			// Let a retry deliver it again.
			_, err := db.ExecContext(ctx, "UPDATE mail_outbox SET status='queued' WHERE id=?", id)
			requireOK(t, err)
			sent := memory.Sent()
			return sent[len(sent)-1]
		}
		msg := deliver("sender@example.test")
		if !strings.Contains(msg.Text, "/api/envelopes/sr_"+f.id+"/signed.pdf") || downloadLink.MatchString(msg.Text) {
			t.Fatal("sender should get the app's links")
		}
		msg = deliver("alice@example.test")
		if strings.Contains(msg.Text+msg.HTML, "/api/") || strings.Contains(msg.Text+msg.HTML, "pending-") || strings.Contains(msg.Text, downloadPrefix) {
			t.Fatal("signer email carries session links or the delivery reference")
		}
		links := downloadLink.FindAllStringSubmatch(msg.Text, -1)
		if len(links) != 2 || links[0][1] != links[1][1] || !strings.Contains(msg.HTML, links[0][0]) {
			t.Fatalf("signer download links %v", links)
		}
		token := links[0][1]
		count(t, db, "SELECT count(*) FROM completion_downloads WHERE token_hash=? AND email='alice@example.test'", 1, tokenHash(token))

		get := func(path string, want int) []byte {
			t.Helper()
			res := httptest.NewRecorder()
			f.mux.ServeHTTP(res, httptest.NewRequest("GET", path, nil))
			if res.Code != want {
				t.Fatalf("GET %s = %d, want %d", path, res.Code, want)
			}
			if downloadLink.MatchString(path) && (res.Header().Get("Cache-Control") != "no-store" || res.Header().Get("Referrer-Policy") != "no-referrer") {
				t.Fatal("unsafe download headers")
			}
			if strings.Contains(res.Body.String(), token) {
				t.Fatal("token echoed")
			}
			return res.Body.Bytes()
		}
		if !bytes.Equal(get("/download/"+token+"/signed.pdf", 200), signed) || !bytes.Equal(get("/download/"+token+"/certificate.pdf", 200), cert) {
			t.Fatal("download is not the finished file")
		}
		get("/download/"+token+"/document.pdf", 404)
		get("/download/"+strings.Repeat("A", 43)+"/signed.pdf", 404)
		get("/download/"+token[:42]+"/signed.pdf", 404)

		// A retried delivery replaces the token; the old one stops working.
		again := downloadLink.FindStringSubmatch(deliver("alice@example.test").Text)
		if again == nil || again[1] == token {
			t.Fatal("retry did not mint a fresh token")
		}
		get("/download/"+token+"/signed.pdf", 404)
		get("/download/"+again[1]+"/signed.pdf", 200)
		cc := deliver("records@example.test")
		ccLinks := downloadLink.FindStringSubmatch(cc.Text)
		if len(ccLinks) == 0 || ccLinks[1] == token || strings.Contains(cc.Text+cc.HTML, "/sign/") {
			t.Fatal("wrong CC link")
		}
		if !bytes.Equal(get("/download/"+ccLinks[1]+"/signed.pdf", 200), signed) {
			t.Fatal("wrong CC download")
		}
		// Bob's link is his own, and links expire.
		bob := downloadLink.FindStringSubmatch(deliver("bob@example.test").Text)
		get("/download/"+bob[1]+"/certificate.pdf", 200)
		_, err := db.ExecContext(ctx, "UPDATE completion_downloads SET expires_at=? WHERE token_hash=?", store.Now(), tokenHash(bob[1]))
		requireOK(t, err)
		get("/download/"+bob[1]+"/certificate.pdf", 404)
		get("/download/"+again[1]+"/certificate.pdf", 200)
		// An expired grant is not delivered at all.
		before := len(memory.Sent())
		_, err = db.ExecContext(ctx, "UPDATE completion_downloads SET expires_at=? WHERE email='alice@example.test'", store.Now())
		requireOK(t, err)
		var id string
		requireOK(t, db.QueryRowContext(ctx, "SELECT id FROM mail_outbox WHERE subject='Completed: Large agreement' AND to_addr='alice@example.test'").Scan(&id))
		payload, _ := json.Marshal(map[string]string{"outbox_id": id})
		requireOK(t, outbox.HandleSend(ctx, jobs.Job{Payload: payload, Attempt: 1, MaxAttempts: 3}))
		if len(memory.Sent()) != before {
			t.Fatal("delivered a dead download link")
		}
		t.Run("certificate recipient", func(t *testing.T) {
			text := strings.Join(strings.Fields(pdfTool(t, "pdftotext", cert, "-", "-")), " ")
			if !strings.Contains(text, "Records Office") || !strings.Contains(text, "CC RECIPIENT") {
				t.Fatal("CC name or role missing from certificate PDF")
			}
		})
	})
}
