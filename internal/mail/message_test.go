package mail_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	netmail "net/mail"
	"strings"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/mail"
)

type parsedMIME struct {
	Msg         *netmail.Message
	Text        string
	HTML        string
	Attachments []parsedAttachment
}

type parsedAttachment struct {
	Filename    string
	ContentType string
	Data        []byte
}

func parseMIME(t *testing.T, raw []byte) parsedMIME {
	t.Helper()
	msg, err := netmail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("net/mail.ReadMessage failed: %v\nraw:\n%s", err, raw)
	}
	res := parsedMIME{Msg: msg}
	mediaType, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil {
		t.Fatalf("parsing top Content-Type %q: %v", msg.Header.Get("Content-Type"), err)
	}
	readMultipart(t, mediaType, params["boundary"], msg.Body, &res)
	return res
}

func readMultipart(t *testing.T, mediaType, boundary string, r io.Reader, out *parsedMIME) {
	t.Helper()
	mr := multipart.NewReader(r, boundary)
	for {
		p, err := mr.NextRawPart()
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			t.Fatalf("reading part in %s: %v", mediaType, err)
		}
		ct, params, err := mime.ParseMediaType(p.Header.Get("Content-Type"))
		if err != nil {
			t.Fatalf("parsing part Content-Type %q: %v", p.Header.Get("Content-Type"), err)
		}
		if strings.HasPrefix(ct, "multipart/") {
			readMultipart(t, ct, params["boundary"], p, out)
			continue
		}

		cte := strings.ToLower(strings.TrimSpace(p.Header.Get("Content-Transfer-Encoding")))
		var body []byte
		switch cte {
		case "quoted-printable":
			body, err = io.ReadAll(quotedprintable.NewReader(p))
			if err != nil {
				t.Fatalf("decoding quoted-printable %s: %v", ct, err)
			}
		case "base64":
			rawB64, err := io.ReadAll(p)
			if err != nil {
				t.Fatalf("reading base64 %s: %v", ct, err)
			}
			cleaned := strings.NewReplacer("\r", "", "\n", "").Replace(string(rawB64))
			body, err = base64.StdEncoding.DecodeString(cleaned)
			if err != nil {
				t.Fatalf("decoding base64 %s: %v", ct, err)
			}
		default:
			t.Fatalf("unexpected Content-Transfer-Encoding %q for %s", cte, ct)
		}

		disp, dispParams, _ := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
		switch {
		case disp == "attachment":
			out.Attachments = append(out.Attachments, parsedAttachment{
				Filename:    dispParams["filename"],
				ContentType: ct,
				Data:        body,
			})
		case ct == "text/plain":
			out.Text = string(body)
		case ct == "text/html":
			out.HTML = string(body)
		default:
			t.Fatalf("unexpected MIME part %s (disposition %q)", ct, disp)
		}
	}
}

func normalizeCRLF(s string) string {
	return strings.ReplaceAll(s, "\r\n", "\n")
}

func TestBuildMIMEAlternativeAndHeaders(t *testing.T) {
	fixedNow := time.Date(2026, 6, 15, 14, 30, 0, 0, time.UTC)
	msg := mail.Message{
		From:    mail.Address{Name: "VisiSign", Email: "noreply@sign.example.com"},
		To:      mail.Address{Name: "Ada Lovelace", Email: "ada@example.org"},
		ReplyTo: &mail.Address{Name: "Grace Hopper", Email: "grace@example.org"},
		Subject: "Please sign: Master Services Agreement",
		Text:    "Hi Ada,\n\nPlease review the agreement — thank you!\n" + strings.Repeat("word ", 30),
		HTML:    "<p>Hi Ada,</p><p>Please review the agreement — thank you!</p>",
	}

	raw, err := mail.BuildMIME(msg, mail.BuildOptions{
		Domain: "mail.visioffice.app",
		Now:    func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("BuildMIME: %v", err)
	}

	parsed := parseMIME(t, raw)
	h := parsed.Msg.Header

	if got := h.Get("MIME-Version"); got != "1.0" {
		t.Fatalf("MIME-Version = %q, want 1.0", got)
	}
	gotDate, err := h.Date()
	if err != nil || !gotDate.Equal(fixedNow) {
		t.Fatalf("Date = %v (%v), want %v", gotDate, err, fixedNow)
	}
	msgID := h.Get("Message-ID")
	if !strings.HasPrefix(msgID, "<") || !strings.HasSuffix(msgID, "@mail.visioffice.app>") {
		t.Fatalf("Message-ID = %q, want <...@mail.visioffice.app>", msgID)
	}
	fromAddr, err := netmail.ParseAddress(h.Get("From"))
	if err != nil || fromAddr.Name != "VisiSign" || fromAddr.Address != "noreply@sign.example.com" {
		t.Fatalf("From = %q -> %+v, %v", h.Get("From"), fromAddr, err)
	}
	toAddr, err := netmail.ParseAddress(h.Get("To"))
	if err != nil || toAddr.Name != "Ada Lovelace" || toAddr.Address != "ada@example.org" {
		t.Fatalf("To = %q -> %+v, %v", h.Get("To"), toAddr, err)
	}
	replyAddr, err := netmail.ParseAddress(h.Get("Reply-To"))
	if err != nil || replyAddr.Name != "Grace Hopper" || replyAddr.Address != "grace@example.org" {
		t.Fatalf("Reply-To = %q -> %+v, %v", h.Get("Reply-To"), replyAddr, err)
	}
	ct, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || ct != "multipart/alternative" {
		t.Fatalf("Content-Type = %q, want multipart/alternative", h.Get("Content-Type"))
	}
	if normalizeCRLF(parsed.Text) != msg.Text {
		t.Fatalf("text mismatch:\ngot:  %q\nwant: %q", normalizeCRLF(parsed.Text), msg.Text)
	}
	if normalizeCRLF(parsed.HTML) != msg.HTML {
		t.Fatalf("html mismatch:\ngot:  %q\nwant: %q", normalizeCRLF(parsed.HTML), msg.HTML)
	}
	if len(parsed.Attachments) != 0 {
		t.Fatalf("expected 0 attachments, got %d", len(parsed.Attachments))
	}
}

func TestBuildMIMEOmitsReplyToWhenNil(t *testing.T) {
	raw, err := mail.BuildMIME(mail.Message{
		From:    mail.Address{Email: "noreply@example.com"},
		To:      mail.Address{Email: "user@example.com"},
		Subject: "Hello",
		Text:    "Plain",
		HTML:    "<p>Plain</p>",
	}, mail.BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	parsed := parseMIME(t, raw)
	if v := parsed.Msg.Header.Get("Reply-To"); v != "" {
		t.Fatalf("expected empty Reply-To, got %q", v)
	}
	if id := parsed.Msg.Header.Get("Message-ID"); !strings.HasSuffix(id, "@example.com>") {
		t.Fatalf("Message-ID should fall back to From domain, got %q", id)
	}
}

func TestBuildMIMENonASCIIRoundTrip(t *testing.T) {
	cases := []struct {
		name     string
		fromName string
		toName   string
		subject  string
	}{
		{
			name:     "accented latin",
			fromName: "Société VisiSign — Équipe",
			toName:   "Renée O'Neill",
			subject:  "Veuillez signer : Contrat d'édition (100 €)",
		},
		{
			name:     "japanese and polish",
			fromName: "署名サービス",
			toName:   "山田 太郎",
			subject:  "署名のお願い: 契約書 — Łukasz Żółć",
		},
		{
			name:     "icelandic",
			fromName: "VisiSign",
			toName:   "Björk Guðmundsdóttir",
			subject:  "Undirritun beiðni: Samningur",
		},
	}

	dec := new(mime.WordDecoder)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := mail.BuildMIME(mail.Message{
				From:    mail.Address{Name: tc.fromName, Email: "noreply@example.com"},
				To:      mail.Address{Name: tc.toName, Email: "signer@example.com"},
				Subject: tc.subject,
				Text:    "Body with UTF-8: " + tc.subject,
				HTML:    "<p>Body with UTF-8: " + tc.subject + "</p>",
			}, mail.BuildOptions{})
			if err != nil {
				t.Fatalf("BuildMIME: %v", err)
			}

			// Verify raw headers contain only printable ASCII (RFC 2047 encoded).
			headerBlock, _, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
			if !ok {
				t.Fatal("missing header/body separator")
			}
			for i, b := range headerBlock {
				if b > 0x7e {
					t.Fatalf("non-ASCII byte 0x%02x in raw header at offset %d", b, i)
				}
			}

			parsed := parseMIME(t, raw)
			from, err := netmail.ParseAddress(parsed.Msg.Header.Get("From"))
			if err != nil || from.Name != tc.fromName {
				t.Fatalf("From name = %q (%v), want %q", from.Name, err, tc.fromName)
			}
			to, err := netmail.ParseAddress(parsed.Msg.Header.Get("To"))
			if err != nil || to.Name != tc.toName {
				t.Fatalf("To name = %q (%v), want %q", to.Name, err, tc.toName)
			}
			gotSubj, err := dec.DecodeHeader(parsed.Msg.Header.Get("Subject"))
			if err != nil || gotSubj != tc.subject {
				t.Fatalf("Subject = %q (%v), want %q", gotSubj, err, tc.subject)
			}
			if !strings.Contains(normalizeCRLF(parsed.Text), tc.subject) {
				t.Fatalf("decoded text missing UTF-8 content: %q", parsed.Text)
			}
		})
	}
}

func TestBuildMIMEWithPDFAttachments(t *testing.T) {
	pdfBytes := append([]byte("%PDF-1.7\n"), bytes.Repeat([]byte{0x00, 0x01, 0xff, 0xfe, 'A', 'B'}, 200)...)
	certBytes := []byte("%PDF-1.7\n%certificate bytes")

	raw, err := mail.BuildMIME(mail.Message{
		From:    mail.Address{Name: "VisiSign", Email: "noreply@example.com"},
		To:      mail.Address{Name: "Ada", Email: "ada@example.com"},
		Subject: "Completed: NDA",
		Text:    "Signed copy attached.",
		HTML:    "<p>Signed copy attached.</p>",
		Attachments: []mail.Attachment{
			{Filename: "NDA — Signed.pdf", Data: pdfBytes},
			{Filename: "certificate.pdf", ContentType: "application/pdf", Data: certBytes},
		},
	}, mail.BuildOptions{})
	if err != nil {
		t.Fatalf("BuildMIME: %v", err)
	}

	parsed := parseMIME(t, raw)
	ct, _, _ := mime.ParseMediaType(parsed.Msg.Header.Get("Content-Type"))
	if ct != "multipart/mixed" {
		t.Fatalf("top Content-Type = %q, want multipart/mixed", ct)
	}
	if len(parsed.Attachments) != 2 {
		t.Fatalf("got %d attachments, want 2", len(parsed.Attachments))
	}
	if parsed.Attachments[0].Filename != "NDA — Signed.pdf" ||
		parsed.Attachments[0].ContentType != "application/pdf" ||
		!bytes.Equal(parsed.Attachments[0].Data, pdfBytes) {
		t.Fatalf("attachment 0 mismatch: filename=%q ct=%q len=%d",
			parsed.Attachments[0].Filename, parsed.Attachments[0].ContentType, len(parsed.Attachments[0].Data))
	}
	if parsed.Attachments[1].Filename != "certificate.pdf" || !bytes.Equal(parsed.Attachments[1].Data, certBytes) {
		t.Fatalf("attachment 1 mismatch: filename=%q", parsed.Attachments[1].Filename)
	}
}

func TestBuildMIMEAttachmentSizeCapAndFallback(t *testing.T) {
	bigPDF := bytes.Repeat([]byte("%PDF"), 1024) // 4096 bytes

	// With fallback links: omits attachments, switches to multipart/alternative, includes links.
	raw, err := mail.BuildMIME(mail.Message{
		From:    mail.Address{Email: "noreply@example.com"},
		To:      mail.Address{Email: "ada@example.com"},
		Subject: "Completed: Big Contract",
		Text:    "Your document is complete.",
		HTML:    "<html><body><p>Your document is complete.</p></body></html>",
		Attachments: []mail.Attachment{
			{Filename: "big.pdf", Data: bigPDF},
		},
		FallbackLinks: []mail.Link{
			{Label: "Download signed PDF", URL: "https://sign.example.com/d/123"},
		},
	}, mail.BuildOptions{MaxAttachmentBytes: 1024})
	if err != nil {
		t.Fatalf("BuildMIME with fallback: %v", err)
	}
	parsed := parseMIME(t, raw)
	ct, _, _ := mime.ParseMediaType(parsed.Msg.Header.Get("Content-Type"))
	if ct != "multipart/alternative" {
		t.Fatalf("Content-Type = %q, want multipart/alternative after fallback", ct)
	}
	if len(parsed.Attachments) != 0 {
		t.Fatalf("expected 0 attachments after fallback, got %d", len(parsed.Attachments))
	}
	if !strings.Contains(parsed.Text, "https://sign.example.com/d/123") {
		t.Fatalf("fallback link missing from text: %s", parsed.Text)
	}
	if !strings.Contains(parsed.HTML, "https://sign.example.com/d/123") {
		t.Fatalf("fallback link missing from html: %s", parsed.HTML)
	}

	// Without fallback links: refuses with ErrAttachmentTooLarge.
	_, err = mail.BuildMIME(mail.Message{
		From:    mail.Address{Email: "noreply@example.com"},
		To:      mail.Address{Email: "ada@example.com"},
		Subject: "Completed: Big Contract",
		Text:    "Body",
		HTML:    "<p>Body</p>",
		Attachments: []mail.Attachment{
			{Filename: "big.pdf", Data: bigPDF},
		},
	}, mail.BuildOptions{MaxAttachmentBytes: 1024})
	if !errors.Is(err, mail.ErrAttachmentTooLarge) {
		t.Fatalf("got err = %v, want ErrAttachmentTooLarge", err)
	}
}

func TestHeaderInjectionRefused(t *testing.T) {
	base := func() mail.Message {
		return mail.Message{
			From:    mail.Address{Name: "VisiSign", Email: "noreply@example.com"},
			To:      mail.Address{Name: "Ada", Email: "ada@example.com"},
			Subject: "Hello",
			Text:    "Body",
			HTML:    "<p>Body</p>",
		}
	}

	cases := []struct {
		name    string
		mutate  func(*mail.Message, *mail.BuildOptions)
		wantErr error
	}{
		{
			name:    "CRLF in subject",
			mutate:  func(m *mail.Message, _ *mail.BuildOptions) { m.Subject = "Hi\r\nBcc: evil@example.com" },
			wantErr: mail.ErrHeaderInjection,
		},
		{
			name:    "LF in subject",
			mutate:  func(m *mail.Message, _ *mail.BuildOptions) { m.Subject = "Hi\nBcc: evil@example.com" },
			wantErr: mail.ErrHeaderInjection,
		},
		{
			name:    "CR in subject",
			mutate:  func(m *mail.Message, _ *mail.BuildOptions) { m.Subject = "Hi\rBcc: evil@example.com" },
			wantErr: mail.ErrHeaderInjection,
		},
		{
			name:    "NUL in subject",
			mutate:  func(m *mail.Message, _ *mail.BuildOptions) { m.Subject = "Hi\x00evil" },
			wantErr: mail.ErrHeaderInjection,
		},
		{
			name:    "CRLF in To name",
			mutate:  func(m *mail.Message, _ *mail.BuildOptions) { m.To.Name = "Ada\r\nCc: evil@example.com" },
			wantErr: mail.ErrHeaderInjection,
		},
		{
			name:    "CRLF in To email",
			mutate:  func(m *mail.Message, _ *mail.BuildOptions) { m.To.Email = "ada@example.com\r\nBcc: evil@example.com" },
			wantErr: mail.ErrHeaderInjection,
		},
		{
			name:    "multiple recipients smuggled in To email",
			mutate:  func(m *mail.Message, _ *mail.BuildOptions) { m.To.Email = "ada@example.com, evil@example.com" },
			wantErr: mail.ErrInvalidMessage,
		},
		{
			name:    "CRLF in From name",
			mutate:  func(m *mail.Message, _ *mail.BuildOptions) { m.From.Name = "VisiSign\r\nX-Evil: 1" },
			wantErr: mail.ErrHeaderInjection,
		},
		{
			name:    "LF in From email",
			mutate:  func(m *mail.Message, _ *mail.BuildOptions) { m.From.Email = "noreply@example.com\nX-Evil: 1" },
			wantErr: mail.ErrHeaderInjection,
		},
		{
			name: "CRLF in Reply-To name",
			mutate: func(m *mail.Message, _ *mail.BuildOptions) {
				m.ReplyTo = &mail.Address{Name: "Sender\r\nX-Evil: 1", Email: "s@example.com"}
			},
			wantErr: mail.ErrHeaderInjection,
		},
		{
			name: "CRLF in attachment filename",
			mutate: func(m *mail.Message, _ *mail.BuildOptions) {
				m.Attachments = []mail.Attachment{{Filename: "doc.pdf\r\nX-Evil: 1", Data: []byte("pdf")}}
			},
			wantErr: mail.ErrHeaderInjection,
		},
		{
			name: "CRLF in attachment content type",
			mutate: func(m *mail.Message, _ *mail.BuildOptions) {
				m.Attachments = []mail.Attachment{{Filename: "doc.pdf", ContentType: "application/pdf\r\nX-Evil: 1", Data: []byte("pdf")}}
			},
			wantErr: mail.ErrHeaderInjection,
		},
		{
			name:    "CRLF in Message-ID domain",
			mutate:  func(_ *mail.Message, o *mail.BuildOptions) { o.Domain = "example.com\r\nX-Evil: 1" },
			wantErr: mail.ErrHeaderInjection,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := base()
			var opts mail.BuildOptions
			tc.mutate(&m, &opts)
			if _, err := mail.BuildMIME(m, opts); !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err = %v, want %v", err, tc.wantErr)
			}
		})
	}

	if _, err := mail.ParseAddress("Ada <ada@example.com>\r\nBcc: evil@example.com"); !errors.Is(err, mail.ErrHeaderInjection) {
		t.Fatalf("ParseAddress allowed CRLF: %v", err)
	}
}
