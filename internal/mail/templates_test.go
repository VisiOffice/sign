package mail_test

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/mail"
)

var updateGolden = flag.Bool("update", false, "update golden template files")

func TestTemplateGoldens(t *testing.T) {
	fixedTime := time.Date(2026, 7, 15, 16, 0, 0, 0, time.UTC)
	orgBrand := mail.Branding{
		ProductName:      "VisiSign",
		OrganizationName: "Acme Legal LLP",
		AccentColor:      "#1d4ed8",
	}
	defaultBrand := mail.Branding{}

	cases := []struct {
		name  string
		build func() (mail.Message, error)
	}{
		{
			name: "signing_request",
			build: func() (mail.Message, error) {
				return mail.SigningRequest(mail.SigningRequestData{
					To:            mail.Address{Name: "Ada Lovelace", Email: "ada@example.org"},
					Branding:      orgBrand,
					SenderName:    "Grace Hopper",
					SenderEmail:   "grace@acme.example",
					DocumentTitle: "Master Services Agreement",
					Message:       "Please review section 4 and sign before Friday.\nThanks!",
					SigningURL:    "https://sign.visioffice.app/sign/example-token-123",
					ExpiresAt:     fixedTime.Add(14 * 24 * time.Hour),
				})
			},
		},
		{
			name: "reminder",
			build: func() (mail.Message, error) {
				return mail.Reminder(mail.ReminderData{
					To:            mail.Address{Name: "Ada Lovelace", Email: "ada@example.org"},
					Branding:      orgBrand,
					SenderName:    "Grace Hopper",
					DocumentTitle: "Master Services Agreement",
					Message:       "Quick reminder — we need this countersigned today.",
					SigningURL:    "https://sign.visioffice.app/sign/example-token-123",
					ExpiresAt:     fixedTime.Add(3 * 24 * time.Hour),
				})
			},
		},
		{
			name: "signer_completed",
			build: func() (mail.Message, error) {
				return mail.SignerCompleted(mail.SignerCompletedData{
					To:               mail.Address{Name: "Ada Lovelace", Email: "ada@example.org"},
					Branding:         orgBrand,
					DocumentTitle:    "Master Services Agreement",
					SignedAt:         fixedTime,
					WaitingForOthers: true,
				})
			},
		},
		{
			name: "all_completed_attached",
			build: func() (mail.Message, error) {
				return mail.AllCompleted(mail.AllCompletedData{
					To:             mail.Address{Name: "Ada Lovelace", Email: "ada@example.org"},
					Branding:       orgBrand,
					DocumentTitle:  "Master Services Agreement",
					CompletedAt:    fixedTime,
					DocumentURL:    "https://sign.visioffice.app/downloads/doc-1",
					CertificateURL: "https://sign.visioffice.app/downloads/cert-1",
					Attachments: []mail.Attachment{
						{Filename: "MSA-signed.pdf", Data: []byte("%PDF-1.7\n")},
					},
				})
			},
		},
		{
			name: "all_completed_links_fallback",
			build: func() (mail.Message, error) {
				return mail.AllCompleted(mail.AllCompletedData{
					To:                 mail.Address{Name: "Grace Hopper", Email: "grace@acme.example"},
					Branding:           defaultBrand,
					DocumentTitle:      "Architectural Blueprints",
					CompletedAt:        fixedTime,
					DocumentURL:        "https://sign.visioffice.app/downloads/doc-2",
					CertificateURL:     "https://sign.visioffice.app/downloads/cert-2",
					Attachments:        []mail.Attachment{{Filename: "huge.pdf", Data: bytes.Repeat([]byte("x"), 2048)}},
					MaxAttachmentBytes: 1024,
				})
			},
		},
		{
			name: "declined",
			build: func() (mail.Message, error) {
				return mail.Declined(mail.DeclinedData{
					To:            mail.Address{Name: "Grace Hopper", Email: "grace@acme.example"},
					Branding:      orgBrand,
					DocumentTitle: "Master Services Agreement",
					SignerName:    "Ada Lovelace",
					SignerEmail:   "ada@example.org",
					Reason:        "The liability cap in section 9 does not match our agreed terms.",
					DeclinedAt:    fixedTime,
					EnvelopeURL:   "https://sign.visioffice.app/documents/env-1",
				})
			},
		},
		{
			name: "voided",
			build: func() (mail.Message, error) {
				return mail.Voided(mail.VoidedData{
					To:            mail.Address{Name: "Ada Lovelace", Email: "ada@example.org"},
					Branding:      orgBrand,
					SenderName:    "Grace Hopper",
					DocumentTitle: "Master Services Agreement",
					Reason:        "Uploaded an outdated draft; a revised version will follow.",
					VoidedAt:      fixedTime,
				})
			},
		},
		{
			name: "expired",
			build: func() (mail.Message, error) {
				return mail.Expired(mail.ExpiredData{
					To:            mail.Address{Name: "Grace Hopper", Email: "grace@acme.example"},
					Branding:      defaultBrand,
					DocumentTitle: "Non-Disclosure Agreement",
					ExpiredAt:     fixedTime,
					EnvelopeURL:   "https://sign.visioffice.app/documents/env-2",
				})
			},
		},
		{
			name: "sign_in_link",
			build: func() (mail.Message, error) {
				return mail.SignInLink(mail.SignInLinkData{
					To:        mail.Address{Name: "Ada Lovelace", Email: "ada@example.org"},
					Branding:  defaultBrand,
					SignInURL: "https://sign.visioffice.app/auth/link?token=example-magic-token",
					ExpiresIn: 15 * time.Minute,
				})
			},
		},
		{
			name: "invite",
			build: func() (mail.Message, error) {
				return mail.Invite(mail.InviteData{
					To:          mail.Address{Name: "Charles Babbage", Email: "charles@acme.example"},
					Branding:    orgBrand,
					InviterName: "Grace Hopper",
					Role:        "admin",
					AcceptURL:   "https://sign.visioffice.app/invite/example-invite-token",
					ExpiresAt:   fixedTime.Add(7 * 24 * time.Hour),
				})
			},
		},
	}

	goldenDir := filepath.Join("testdata", "golden")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg, err := tc.build()
			if err != nil {
				t.Fatalf("build template %s: %v", tc.name, err)
			}

			// Hygiene invariants on every rendered HTML email:
			// no tracking pixels, no remote images, no <style> blocks, no ZgotmplZ.
			lowerHTML := strings.ToLower(msg.HTML)
			for _, banned := range []string{"<img", "<style", "<script", "<link", "zgotmplz"} {
				if strings.Contains(lowerHTML, banned) {
					t.Errorf("HTML for %s contains forbidden token %q", tc.name, banned)
				}
			}
			if strings.TrimSpace(msg.Text) == "" || strings.TrimSpace(msg.HTML) == "" {
				t.Fatalf("template %s produced empty text or html", tc.name)
			}

			// Verify every template output builds valid RFC 5322 MIME and round-trips cleanly.
			raw, err := mail.BuildMIME(msg, mail.BuildOptions{
				DefaultFrom: mail.Address{Name: "VisiSign", Email: "noreply@visioffice.app"},
			})
			if err != nil {
				t.Fatalf("BuildMIME(%s): %v", tc.name, err)
			}
			_ = parseMIME(t, raw)

			checkGolden(t, filepath.Join(goldenDir, tc.name+".txt"), msg.Text)
			checkGolden(t, filepath.Join(goldenDir, tc.name+".html"), msg.HTML)
		})
	}
}

func checkGolden(t *testing.T, path, got string) {
	t.Helper()
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	wantBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading golden %s (run with -update to generate): %v", path, err)
	}
	if string(wantBytes) != got {
		t.Fatalf("golden mismatch for %s:\n--- got ---\n%s\n--- want ---\n%s", path, got, string(wantBytes))
	}
}

func TestTemplatesEscapeHTMLAndSanitizeBrandColor(t *testing.T) {
	msg, err := mail.SigningRequest(mail.SigningRequestData{
		To: mail.Address{Name: `<b>Ada</b>`, Email: "ada@example.org"},
		Branding: mail.Branding{
			ProductName:      "VisiSign",
			OrganizationName: `Acme <script>alert(1)</script>`,
			AccentColor:      `red; background-image: url(https://evil.example/px.gif)`,
		},
		SenderName:    `<img src=x onerror=alert(1)>`,
		DocumentTitle: `Contract <script>x</script>`,
		Message:       `Please sign <a href="https://evil.example">now</a>`,
		SigningURL:    "https://sign.example.com/sign/abc",
	})
	if err != nil {
		t.Fatalf("SigningRequest: %v", err)
	}
	lower := strings.ToLower(msg.HTML)
	for _, bad := range []string{"<script>", "<img ", "evil.example/px.gif", "zgotmplz"} {
		if strings.Contains(lower, bad) {
			t.Fatalf("HTML did not escape/sanitize %q:\n%s", bad, msg.HTML)
		}
	}
	if !strings.Contains(msg.HTML, mail.DefaultAccentColor) {
		t.Fatalf("invalid AccentColor did not fall back to default %s", mail.DefaultAccentColor)
	}

	// Reject javascript: URLs in SigningURL.
	if _, err := mail.SigningRequest(mail.SigningRequestData{
		To:            mail.Address{Email: "ada@example.org"},
		DocumentTitle: "Doc",
		SigningURL:    "javascript:alert(1)",
	}); err == nil {
		t.Fatal("accepted javascript: URL in SigningRequest")
	}
}

func TestAllCompletedAttachmentOverflowFallback(t *testing.T) {
	msg, err := mail.AllCompleted(mail.AllCompletedData{
		To:                 mail.Address{Email: "ada@example.org"},
		DocumentTitle:      "Large Bundle",
		DocumentURL:        "https://sign.example.com/d/1",
		Attachments:        []mail.Attachment{{Filename: "big.pdf", Data: bytes.Repeat([]byte("a"), 2048)}},
		MaxAttachmentBytes: 1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Attachments) != 0 {
		t.Fatalf("expected attachments omitted when over cap, got %d", len(msg.Attachments))
	}
	if !strings.Contains(msg.Text, "exceed the email attachment size limit") {
		t.Fatalf("expected size-limit fallback note in text:\n%s", msg.Text)
	}
}
