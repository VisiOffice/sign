package mail_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/VisiOffice/sign/internal/mail"
)

func TestLogTransportNeverPrintsBody(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	tr := mail.NewLogTransport(logger)

	secretToken := "super_secret_256bit_signing_token_do_not_log"
	bodyMarker := "CONFIDENTIAL_BODY_MARKER"
	htmlMarker := "CONFIDENTIAL_HTML_MARKER"

	err := tr.Send(context.Background(), mail.Message{
		Kind:    mail.KindSigningRequest,
		To:      mail.Address{Name: "Ada Lovelace", Email: "ada@example.com"},
		Subject: "Please sign: NDA",
		Text:    bodyMarker + " https://sign.example.com/sign/" + secretToken,
		HTML:    "<p>" + htmlMarker + ` <a href="https://sign.example.com/sign/` + secretToken + `">Sign</a></p>`,
	})
	if err != nil {
		t.Fatalf("LogTransport.Send: %v", err)
	}

	logged := buf.String()
	if !strings.Contains(logged, "ada@example.com") {
		t.Fatalf("log missing recipient: %s", logged)
	}
	if !strings.Contains(logged, "Please sign: NDA") {
		t.Fatalf("log missing subject: %s", logged)
	}
	for _, forbidden := range []string{secretToken, bodyMarker, htmlMarker, "https://sign.example.com"} {
		if strings.Contains(logged, forbidden) {
			t.Fatalf("LogTransport leaked %q in log output: %s", forbidden, logged)
		}
	}
}

func TestMemoryTransport(t *testing.T) {
	tr := mail.NewMemoryTransport()

	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := tr.Send(context.Background(), mail.Message{
				To:      mail.Address{Email: "user@example.com"},
				Subject: "Hi",
				Text:    "Hello",
				HTML:    "<p>Hello</p>",
				Attachments: []mail.Attachment{
					{Filename: "a.pdf", Data: []byte("pdf")},
				},
			}); err != nil {
				t.Errorf("Send: %v", err)
			}
		}()
	}
	wg.Wait()

	if tr.Count() != 20 {
		t.Fatalf("Count = %d, want 20", tr.Count())
	}

	// Mutating returned slice must not affect stored messages.
	sent := tr.Sent()
	sent[0].Attachments[0].Data[0] = 'X'
	if string(tr.Sent()[0].Attachments[0].Data) != "pdf" {
		t.Fatal("MemoryTransport did not isolate attachment bytes")
	}

	// Error hook prevents recording.
	boom := errors.New("boom")
	tr.SetSendFunc(func(context.Context, mail.Message) error { return boom })
	if err := tr.Send(context.Background(), mail.Message{
		To:      mail.Address{Email: "user@example.com"},
		Subject: "Fail",
		Text:    "x",
	}); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want boom", err)
	}
	if tr.Count() != 20 {
		t.Fatalf("failed Send was recorded: count=%d", tr.Count())
	}

	tr.Reset()
	if tr.Count() != 0 {
		t.Fatalf("Count after Reset = %d, want 0", tr.Count())
	}
}
