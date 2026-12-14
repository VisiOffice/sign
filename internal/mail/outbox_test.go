package mail_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

var quietLogger = slog.New(slog.NewTextHandler(io.Discard, nil))

// eachDB runs fn against SQLite and (when VISISIGN_TEST_POSTGRES_URL is set) Postgres.
// When all numbered migrations are contiguous (on main), it delegates directly to storetest.Each.
// On this isolated worktree branch (where 0002/0003 live on sibling branches), it applies
// 0001_init.sql and 0004_mail.sql directly so both dialects are tested cleanly.
func eachDB(t *testing.T, fn func(t *testing.T, db *store.DB)) {
	t.Helper()
	storetest.Each(t, fn)
}


func startTestQueue(t *testing.T, db *store.DB, outbox *mail.Outbox) *jobs.Queue {
	t.Helper()
	q := jobs.New(db, jobs.Options{
		PollInterval: 10 * time.Millisecond,
		Lease:        2 * time.Second,
		BaseBackoff:  15 * time.Millisecond,
		MaxBackoff:   50 * time.Millisecond,
		Logger:       quietLogger,
	})
	if err := outbox.Register(q); err != nil {
		t.Fatal(err)
	}
	if err := q.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = q.Stop(ctx)
	})
	return q
}

func waitOutbox(t *testing.T, db *store.DB, id string, cond func(mail.OutboxRecord) bool) mail.OutboxRecord {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		rec, err := mail.Get(context.Background(), db, id)
		if err != nil {
			t.Fatal(err)
		}
		if cond(rec) {
			return rec
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for outbox %s; state=%+v", id, rec)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestOutboxEnqueueTxRollbackLeavesNothing(t *testing.T) {
	eachDB(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		var outboxID string
		boom := errors.New("abort transaction")

		err := db.InTx(ctx, func(tx *store.Tx) error {
			var err error
			outboxID, err = mail.Enqueue(ctx, tx, mail.Message{
				Kind:    mail.KindSigningRequest,
				To:      mail.Address{Name: "Ada", Email: "ada@example.com"},
				Subject: "Please sign: NDA",
				Text:    "Sign here",
				HTML:    "<p>Sign here</p>",
			})
			if err != nil {
				return err
			}
			return boom
		})
		if !errors.Is(err, boom) {
			t.Fatalf("InTx err = %v, want boom", err)
		}
		if _, err := mail.Get(ctx, db, outboxID); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("outbox row survived rollback: %v", err)
		}
		var outboxCount, jobsCount int
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM mail_outbox").Scan(&outboxCount); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs").Scan(&jobsCount); err != nil {
			t.Fatal(err)
		}
		if outboxCount != 0 || jobsCount != 0 {
			t.Fatalf("rows left after rollback: mail_outbox=%d jobs=%d", outboxCount, jobsCount)
		}
	})
}

func TestOutboxRetriesOn4xxAndSucceeds(t *testing.T) {
	eachDB(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		srv := startFakeSMTP(t, fakeSMTPOptions{
			OfferSTARTTLS: true,
			DataResponses: []string{
				"451 4.7.1 Temporary throttling, try again later",
				"450 4.2.1 Mailbox busy",
				"250 2.0.0 OK",
			},
		})
		tr, err := mail.NewSMTP(mail.SMTPConfig{
			Host:       "127.0.0.1",
			Port:       srv.port,
			From:       mail.Address{Name: "VisiSign", Email: "noreply@example.com"},
			RequireTLS: true,
			TLSConfig:  srv.clientTLS,
		})
		if err != nil {
			t.Fatal(err)
		}

		outbox := mail.NewOutbox(db, tr, mail.OutboxOptions{Logger: quietLogger})
		startTestQueue(t, db, outbox)

		var outboxID string
		if err := db.InTx(ctx, func(tx *store.Tx) error {
			var err error
			outboxID, err = mail.Enqueue(ctx, tx, mail.Message{
				Kind:    mail.KindSigningRequest,
				To:      mail.Address{Name: "Ada", Email: "ada@example.com"},
				Subject: "Please sign: Retried Doc",
				Text:    "Sign at https://sign.example.com/sign/secret_tok",
				HTML:    "<p>Sign</p>",
			})
			return err
		}); err != nil {
			t.Fatal(err)
		}

		rec := waitOutbox(t, db, outboxID, func(r mail.OutboxRecord) bool {
			return r.Status == mail.StatusSent
		})
		if rec.Attempts != 3 || rec.SentAt == nil || rec.LastError != "" {
			t.Fatalf("unexpected sent record: %+v", rec)
		}
		if srv.Attempts() != 3 || len(srv.Received()) != 1 {
			t.Fatalf("smtp attempts=%d received=%d, want 3 and 1", srv.Attempts(), len(srv.Received()))
		}
	})
}

func TestOutboxStopsOn5xxPermanentError(t *testing.T) {
	eachDB(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		srv := startFakeSMTP(t, fakeSMTPOptions{
			OfferSTARTTLS: true,
			RcptResponses: []string{
				"550 5.1.1 User unknown",
			},
		})
		tr, err := mail.NewSMTP(mail.SMTPConfig{
			Host:       "127.0.0.1",
			Port:       srv.port,
			From:       mail.Address{Name: "VisiSign", Email: "noreply@example.com"},
			RequireTLS: true,
			TLSConfig:  srv.clientTLS,
		})
		if err != nil {
			t.Fatal(err)
		}

		outbox := mail.NewOutbox(db, tr, mail.OutboxOptions{Logger: quietLogger})
		startTestQueue(t, db, outbox)

		secretTok := "super_secret_signing_token_xyz"
		outboxID, err := mail.Enqueue(ctx, db, mail.Message{
			Kind:    mail.KindSigningRequest,
			To:      mail.Address{Email: "bounce@example.com"},
			Subject: "Please sign: Bounce Test",
			Text:    "https://sign.example.com/sign/" + secretTok,
			HTML:    "<p>https://sign.example.com/sign/" + secretTok + "</p>",
		})
		if err != nil {
			t.Fatal(err)
		}

		rec := waitOutbox(t, db, outboxID, func(r mail.OutboxRecord) bool {
			return r.Status == mail.StatusFailed
		})
		// Give the worker a short beat to confirm it does not retry.
		time.Sleep(80 * time.Millisecond)

		if rec.Attempts != 1 || srv.Attempts() != 1 {
			t.Fatalf("5xx should stop immediately: rec.Attempts=%d smtp.Attempts=%d", rec.Attempts, srv.Attempts())
		}
		if rec.SentAt != nil {
			t.Fatalf("failed row should have nil SentAt: %+v", rec)
		}
		if !strings.Contains(rec.LastError, "550") {
			t.Fatalf("last_error should record SMTP 550, got %q", rec.LastError)
		}
		if strings.Contains(rec.LastError, secretTok) {
			t.Fatalf("last_error leaked signing token: %q", rec.LastError)
		}

		// Verify job itself is dead and its payload contains no body/token.
		var jobPayload string
		var deadAt sql.NullTime
		if err := db.QueryRowContext(ctx, "SELECT payload, dead_at FROM jobs WHERE kind = ?", mail.JobKindSend).Scan(&jobPayload, &deadAt); err != nil {
			t.Fatal(err)
		}
		if !deadAt.Valid {
			t.Fatal("job was not marked dead on 5xx")
		}
		if strings.Contains(jobPayload, secretTok) {
			t.Fatalf("jobs.payload leaked signing token: %s", jobPayload)
		}
	})
}

func TestOutboxBlobAttachmentsAndSizeFallbackAndIntegrity(t *testing.T) {
	eachDB(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		diskStore, err := blob.NewDisk(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		blobs := blob.Tracked(diskStore, "disk", store.BlobRegistry{DB: db})

		smallPDF := []byte("%PDF-1.7\nsmall signed document")
		smallInfo, err := blobs.Put(ctx, "envelopes/1/signed.pdf", bytes.NewReader(smallPDF), "application/pdf")
		if err != nil {
			t.Fatal(err)
		}

		bigPDF := bytes.Repeat([]byte("%PDF-BIG"), 512) // 4096 bytes
		bigInfo, err := blobs.Put(ctx, "envelopes/2/big.pdf", bytes.NewReader(bigPDF), "application/pdf")
		if err != nil {
			t.Fatal(err)
		}

		corruptPDF := []byte("%PDF-1.7\noriginal bytes")
		corruptInfo, err := blobs.Put(ctx, "envelopes/3/corrupt.pdf", bytes.NewReader(corruptPDF), "application/pdf")
		if err != nil {
			t.Fatal(err)
		}
		// Corrupt the blob by passing a wrong expected SHA-256 on the attachment ref.
		wrongSHA := strings.Repeat("0", 64)

		mem := mail.NewMemoryTransport()
		outbox := mail.NewOutbox(db, mem, mail.OutboxOptions{
			Blobs:              blobs,
			DefaultFrom:        mail.Address{Name: "VisiSign", Email: "noreply@example.com"},
			MaxAttachmentBytes: 1024,
			Logger:             quietLogger,
		})
		startTestQueue(t, db, outbox)

		// 1. Small blob: attached cleanly.
		smallID, err := mail.Enqueue(ctx, db, mail.Message{
			Kind:    mail.KindAllCompleted,
			To:      mail.Address{Email: "small@example.com"},
			Subject: "Completed: Small",
			Text:    "Completed.",
			HTML:    "<p>Completed.</p>",
			BlobAttachments: []mail.BlobAttachment{
				{BlobKey: smallInfo.Key, Filename: "signed.pdf", ContentType: "application/pdf"},
			},
			FallbackLinks: []mail.Link{{Label: "Download", URL: "https://sign.example.com/d/1"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		waitOutbox(t, db, smallID, func(r mail.OutboxRecord) bool { return r.Status == mail.StatusSent })

		// 2. Oversized blob: omitted, falls back to links.
		bigID, err := mail.Enqueue(ctx, db, mail.Message{
			Kind:    mail.KindAllCompleted,
			To:      mail.Address{Email: "big@example.com"},
			Subject: "Completed: Big",
			Text:    "Completed.",
			HTML:    "<html><body><p>Completed.</p></body></html>",
			BlobAttachments: []mail.BlobAttachment{
				{BlobKey: bigInfo.Key, Filename: "big.pdf", ContentType: "application/pdf"},
			},
			FallbackLinks: []mail.Link{{Label: "Download signed PDF", URL: "https://sign.example.com/d/2"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		waitOutbox(t, db, bigID, func(r mail.OutboxRecord) bool { return r.Status == mail.StatusSent })

		// 3. SHA-256 mismatch: MUST fail permanently (Invariant #1: never silently repair or fall back).
		badID, err := mail.Enqueue(ctx, db, mail.Message{
			Kind:    mail.KindAllCompleted,
			To:      mail.Address{Email: "bad@example.com"},
			Subject: "Completed: Corrupt",
			Text:    "Completed.",
			HTML:    "<p>Completed.</p>",
			BlobAttachments: []mail.BlobAttachment{
				{BlobKey: corruptInfo.Key, SHA256: wrongSHA, Filename: "corrupt.pdf", ContentType: "application/pdf", Size: corruptInfo.Size},
			},
			FallbackLinks: []mail.Link{{Label: "Download", URL: "https://sign.example.com/d/3"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		badRec := waitOutbox(t, db, badID, func(r mail.OutboxRecord) bool { return r.Status == mail.StatusFailed })
		if badRec.Attempts != 1 || !strings.Contains(badRec.LastError, "SHA-256") {
			t.Fatalf("integrity failure record: %+v", badRec)
		}

		// Verify delivered messages.
		sent := mem.Sent()
		if len(sent) != 2 {
			t.Fatalf("sent %d messages, want 2", len(sent))
		}
		byTo := map[string]mail.Message{}
		for _, m := range sent {
			byTo[m.To.Email] = m
		}
		sm := byTo["small@example.com"]
		if len(sm.Attachments) != 1 || !bytes.Equal(sm.Attachments[0].Data, smallPDF) || sm.Attachments[0].Filename != "signed.pdf" {
			t.Fatalf("small message attachments mismatch: %+v", sm.Attachments)
		}
		bm := byTo["big@example.com"]
		if len(bm.Attachments) != 0 {
			t.Fatalf("big message should have 0 attachments, got %d", len(bm.Attachments))
		}
		if !strings.Contains(bm.Text, "https://sign.example.com/d/2") || !strings.Contains(bm.HTML, "https://sign.example.com/d/2") {
			t.Fatalf("big message missing fallback links:\ntext=%s\nhtml=%s", bm.Text, bm.HTML)
		}
	})
}

func TestOutboxPurgeExpiredBodiesAfter30Days(t *testing.T) {
	eachDB(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		now := store.Now()

		insertRow := func(status mail.Status, sentAt *time.Time, subject string) string {
			id := store.NewID()
			_, err := db.ExecContext(ctx, `INSERT INTO mail_outbox (
				id, kind, to_addr, to_name, subject, body_text, body_html,
				attachments, fallback_links, status, attempts, created_at, sent_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				id, mail.KindSigningRequest, "ada@example.com", "Ada", subject,
				"Sensitive body with https://sign.example.com/sign/tok",
				"<p>Sensitive HTML</p>",
				`[{"blob_key":"a/b.pdf","filename":"b.pdf"}]`,
				`[{"label":"Download","url":"https://sign.example.com/d/1"}]`,
				string(status), 1, now.Add(-40*24*time.Hour), sentAt,
			)
			if err != nil {
				t.Fatal(err)
			}
			return id
		}

		oldSentTime := now.Add(-31 * 24 * time.Hour)
		recentSentTime := now.Add(-29 * 24 * time.Hour)

		oldSentID := insertRow(mail.StatusSent, &oldSentTime, "Old Sent")
		recentSentID := insertRow(mail.StatusSent, &recentSentTime, "Recent Sent")
		queuedID := insertRow(mail.StatusQueued, nil, "Still Queued")

		n, err := mail.PurgeExpiredBodies(ctx, db, now)
		if err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("purged %d rows, want 1", n)
		}

		// Old sent row: body & fallback links deleted, metadata kept!
		oldRec, err := mail.Get(ctx, db, oldSentID)
		if err != nil {
			t.Fatal(err)
		}
		if oldRec.BodyText != "" || oldRec.BodyHTML != "" || len(oldRec.FallbackLinks) != 0 || oldRec.BodyPurgedAt == nil {
			t.Fatalf("old row body not purged: %+v", oldRec)
		}
		if oldRec.Subject != "Old Sent" || oldRec.To.Email != "ada@example.com" || oldRec.Kind != mail.KindSigningRequest ||
			oldRec.Status != mail.StatusSent || oldRec.SentAt == nil || len(oldRec.Attachments) != 1 {
			t.Fatalf("old row metadata lost: %+v", oldRec)
		}

		// Recent sent row: body preserved.
		recentRec, err := mail.Get(ctx, db, recentSentID)
		if err != nil {
			t.Fatal(err)
		}
		if recentRec.BodyText == "" || recentRec.BodyHTML == "" || recentRec.BodyPurgedAt != nil {
			t.Fatalf("recent row was prematurely purged: %+v", recentRec)
		}

		// Queued row: untouched.
		queuedRec, err := mail.Get(ctx, db, queuedID)
		if err != nil {
			t.Fatal(err)
		}
		if queuedRec.BodyText == "" || queuedRec.BodyPurgedAt != nil {
			t.Fatalf("queued row was purged: %+v", queuedRec)
		}

		// Idempotent second run.
		n2, err := mail.PurgeExpiredBodies(ctx, db, now)
		if err != nil || n2 != 0 {
			t.Fatalf("second purge = %d, %v, want 0, nil", n2, err)
		}
	})
}

func TestOutboxHandleSendIdempotent(t *testing.T) {
	eachDB(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		mem := mail.NewMemoryTransport()
		outbox := mail.NewOutbox(db, mem, mail.OutboxOptions{Logger: quietLogger})

		id, err := mail.Enqueue(ctx, db, mail.Message{
			Kind:    mail.KindSignInLink,
			To:      mail.Address{Email: "ada@example.com"},
			Subject: "Sign in",
			Text:    "Sign in link",
			HTML:    "<p>Sign in link</p>",
		})
		if err != nil {
			t.Fatal(err)
		}
		job := jobs.Job{
			ID:          "job-1",
			Kind:        mail.JobKindSend,
			Payload:     []byte(`{"outbox_id":"` + id + `"}`),
			Attempt:     1,
			MaxAttempts: 5,
		}
		if err := outbox.HandleSend(ctx, job); err != nil {
			t.Fatalf("first HandleSend: %v", err)
		}
		// Simulate lease loss / redelivery: second HandleSend must NOT send a duplicate email.
		job.Attempt = 2
		if err := outbox.HandleSend(ctx, job); err != nil {
			t.Fatalf("second HandleSend: %v", err)
		}
		if mem.Count() != 1 {
			t.Fatalf("expected exactly 1 send across duplicate job runs, got %d", mem.Count())
		}
	})
}
