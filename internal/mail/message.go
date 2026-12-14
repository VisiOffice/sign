package mail

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	netmail "net/mail"
	"net/textproto"
	"net/url"
	"strings"
	"time"
)

// DefaultMaxAttachmentBytes is the default total raw attachment cap (7 MiB).
// After base64 encoding (~33% overhead), 7 MiB stays under Amazon SES's 10 MB limit.
const DefaultMaxAttachmentBytes int64 = 7 << 20

// Errors returned by message validation, building, and delivery.
var (
	ErrHeaderInjection    = errors.New("mail: header value contains CR, LF or NUL")
	ErrInvalidMessage     = errors.New("mail: invalid message")
	ErrAttachmentTooLarge = errors.New("mail: attachments exceed size cap")
)

// Address is an email address with an optional display name.
type Address struct {
	Name  string `json:"name,omitempty"`
	Email string `json:"email"`
}

// ParseAddress parses a single RFC 5322 address such as "VisiSign <noreply@example.com>"
// or "noreply@example.com". It rejects CR, LF, NUL, and multi-address strings.
func ParseAddress(s string) (Address, error) {
	if err := rejectHeaderInjection("address", s); err != nil {
		return Address{}, err
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return Address{}, fmt.Errorf("%w: empty address", ErrInvalidMessage)
	}
	a, err := netmail.ParseAddress(s)
	if err != nil {
		return Address{}, fmt.Errorf("%w: invalid address: %w", ErrInvalidMessage, err)
	}
	if err := validateEmail(a.Address); err != nil {
		return Address{}, err
	}
	if err := rejectHeaderInjection("address name", a.Name); err != nil {
		return Address{}, err
	}
	return Address{Name: a.Name, Email: a.Address}, nil
}

// IsZero reports whether the address is empty.
func (a Address) IsZero() bool { return a.Email == "" && a.Name == "" }

// Format formats the address as an RFC 5322 header value, RFC 2047 encoding non-ASCII display names.
func (a Address) Format() (string, error) {
	if err := a.Validate("address"); err != nil {
		return "", err
	}
	return (&netmail.Address{Name: a.Name, Address: a.Email}).String(), nil
}

// Validate checks that the address has no header injection characters and a valid bare email.
func (a Address) Validate(field string) error {
	if err := rejectHeaderInjection(field+" name", a.Name); err != nil {
		return err
	}
	if err := rejectHeaderInjection(field+" email", a.Email); err != nil {
		return err
	}
	return validateEmail(a.Email)
}

// Attachment is an in-memory file attachment (typically a PDF).
type Attachment struct {
	Filename    string
	ContentType string // defaults to application/pdf
	Data        []byte
}

// BlobAttachment references a file stored in internal/blob, persisted in mail_outbox.
type BlobAttachment struct {
	BlobKey     string `json:"blob_key"`
	SHA256      string `json:"sha256,omitempty"`
	Filename    string `json:"filename"`
	ContentType string `json:"content_type,omitempty"`
	Size        int64  `json:"size,omitempty"`
}

// Link is a labelled download link used when attachments exceed the size cap.
type Link struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// Message is one outgoing email.
type Message struct {
	Kind            string
	From            Address
	To              Address
	ReplyTo         *Address
	Subject         string
	Text            string
	HTML            string
	Attachments     []Attachment
	BlobAttachments []BlobAttachment
	FallbackLinks   []Link
}

// BuildOptions configure MIME message generation.
type BuildOptions struct {
	// DefaultFrom is used when msg.From is empty.
	DefaultFrom Address
	// Domain is used for the Message-ID header. When empty, the domain of From.Email is used.
	Domain string
	// MaxAttachmentBytes caps total raw attachment bytes. Zero uses DefaultMaxAttachmentBytes.
	MaxAttachmentBytes int64
	// Now returns the timestamp for the Date header. Nil uses time.Now.
	Now func() time.Time
}

// ValidateHeaders checks all header-bound fields of msg for injection and basic validity.
// When requireFrom is false, an empty From is permitted (the transport or outbox fills it in).
func (m Message) ValidateHeaders(requireFrom bool) error {
	if err := rejectHeaderInjection("kind", m.Kind); err != nil {
		return err
	}
	if requireFrom || !m.From.IsZero() {
		if err := m.From.Validate("from"); err != nil {
			return err
		}
	}
	if err := m.To.Validate("to"); err != nil {
		return err
	}
	if m.ReplyTo != nil && !m.ReplyTo.IsZero() {
		if err := m.ReplyTo.Validate("reply_to"); err != nil {
			return err
		}
	}
	if err := rejectHeaderInjection("subject", m.Subject); err != nil {
		return err
	}
	if strings.TrimSpace(m.Subject) == "" {
		return fmt.Errorf("%w: subject is required", ErrInvalidMessage)
	}
	for i, att := range m.Attachments {
		if err := validateAttachmentMeta(att.Filename, att.ContentType); err != nil {
			return fmt.Errorf("attachment %d: %w", i, err)
		}
	}
	for i, att := range m.BlobAttachments {
		if strings.TrimSpace(att.BlobKey) == "" {
			return fmt.Errorf("%w: blob attachment %d has empty blob_key", ErrInvalidMessage, i)
		}
		if err := validateAttachmentMeta(att.Filename, att.ContentType); err != nil {
			return fmt.Errorf("blob attachment %d: %w", i, err)
		}
	}
	for i, l := range m.FallbackLinks {
		if err := validateHTTPURL(l.URL); err != nil {
			return fmt.Errorf("fallback link %d: %w", i, err)
		}
	}
	return nil
}

// BuildMIME encodes msg into an RFC 5322 / MIME byte slice with CRLF line endings.
//
// It produces multipart/alternative (text/plain and text/html, quoted-printable) when there
// are no attachments, and multipart/mixed wrapping multipart/alternative plus base64 PDF
// attachments when attachments are present. If total attachment size exceeds the size cap
// and msg.FallbackLinks is non-empty, attachments are omitted and the fallback links are
// included in the body; otherwise ErrAttachmentTooLarge is returned.
func BuildMIME(msg Message, opts BuildOptions) ([]byte, error) {
	if msg.From.IsZero() {
		msg.From = opts.DefaultFrom
	}
	if err := msg.ValidateHeaders(true); err != nil {
		return nil, err
	}
	if msg.Text == "" && msg.HTML == "" {
		return nil, fmt.Errorf("%w: message body is empty", ErrInvalidMessage)
	}

	domain := strings.TrimSpace(opts.Domain)
	if domain == "" {
		domain = emailDomain(msg.From.Email)
	}
	if err := validateDomain(domain); err != nil {
		return nil, err
	}

	maxBytes := opts.MaxAttachmentBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxAttachmentBytes
	}

	textBody := msg.Text
	htmlBody := msg.HTML
	attachments := msg.Attachments
	if len(attachments) > 0 {
		var total int64
		for _, a := range attachments {
			total += int64(len(a.Data))
		}
		if total > maxBytes {
			if len(msg.FallbackLinks) == 0 {
				return nil, fmt.Errorf("%w: %d bytes exceeds limit of %d bytes", ErrAttachmentTooLarge, total, maxBytes)
			}
			attachments = nil
			textBody, htmlBody = applyFallbackLinks(textBody, htmlBody, msg.FallbackLinks)
		}
	}

	fromHeader, err := msg.From.Format()
	if err != nil {
		return nil, err
	}
	toHeader, err := msg.To.Format()
	if err != nil {
		return nil, err
	}
	var replyToHeader string
	if msg.ReplyTo != nil && !msg.ReplyTo.IsZero() {
		replyToHeader, err = msg.ReplyTo.Format()
		if err != nil {
			return nil, err
		}
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	msgID, err := generateMessageID(domain, now)
	if err != nil {
		return nil, err
	}

	var bodyBuf bytes.Buffer
	var topContentType string

	if len(attachments) == 0 {
		if textBody != "" && htmlBody != "" {
			topContentType, err = writeAlternative(&bodyBuf, textBody, htmlBody)
			if err != nil {
				return nil, err
			}
		} else if htmlBody != "" {
			topContentType = "text/html; charset=utf-8"
			if err := writeQuotedPrintable(&bodyBuf, htmlBody); err != nil {
				return nil, err
			}
		} else {
			topContentType = "text/plain; charset=utf-8"
			if err := writeQuotedPrintable(&bodyBuf, textBody); err != nil {
				return nil, err
			}
		}
	} else {
		mw := multipart.NewWriter(&bodyBuf)
		topContentType = mime.FormatMediaType("multipart/mixed", map[string]string{"boundary": mw.Boundary()})

		if textBody != "" && htmlBody != "" {
			var altBuf bytes.Buffer
			altCT, err := writeAlternative(&altBuf, textBody, htmlBody)
			if err != nil {
				return nil, err
			}
			part, err := mw.CreatePart(textproto.MIMEHeader{
				"Content-Type": {altCT},
			})
			if err != nil {
				return nil, fmt.Errorf("building mime alternative part: %w", err)
			}
			if _, err := part.Write(altBuf.Bytes()); err != nil {
				return nil, fmt.Errorf("writing mime alternative part: %w", err)
			}
		} else if htmlBody != "" {
			if err := writeTextPart(mw, "text/html; charset=utf-8", htmlBody); err != nil {
				return nil, err
			}
		} else {
			if err := writeTextPart(mw, "text/plain; charset=utf-8", textBody); err != nil {
				return nil, err
			}
		}

		for _, att := range attachments {
			if err := writeAttachmentPart(mw, att); err != nil {
				return nil, err
			}
		}
		if err := mw.Close(); err != nil {
			return nil, fmt.Errorf("closing multipart/mixed: %w", err)
		}
	}

	var out bytes.Buffer
	writeHeader(&out, "Date", now.Format(time.RFC1123Z))
	writeHeader(&out, "Message-ID", msgID)
	writeHeader(&out, "From", fromHeader)
	writeHeader(&out, "To", toHeader)
	if replyToHeader != "" {
		writeHeader(&out, "Reply-To", replyToHeader)
	}
	writeHeader(&out, "Subject", encodeHeaderValue(msg.Subject))
	writeHeader(&out, "MIME-Version", "1.0")
	writeHeader(&out, "Content-Type", topContentType)
	if len(attachments) == 0 && (textBody == "" || htmlBody == "") {
		writeHeader(&out, "Content-Transfer-Encoding", "quoted-printable")
	}
	out.WriteString("\r\n")
	out.Write(bodyBuf.Bytes())

	return out.Bytes(), nil
}

func writeHeader(buf *bytes.Buffer, name, value string) {
	buf.WriteString(name)
	buf.WriteString(": ")
	buf.WriteString(value)
	buf.WriteString("\r\n")
}

func writeAlternative(buf *bytes.Buffer, textBody, htmlBody string) (string, error) {
	w := multipart.NewWriter(buf)
	ct := mime.FormatMediaType("multipart/alternative", map[string]string{"boundary": w.Boundary()})
	if err := writeTextPart(w, "text/plain; charset=utf-8", textBody); err != nil {
		return "", err
	}
	if err := writeTextPart(w, "text/html; charset=utf-8", htmlBody); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", fmt.Errorf("closing multipart/alternative: %w", err)
	}
	return ct, nil
}

func writeTextPart(mw *multipart.Writer, contentType, body string) error {
	part, err := mw.CreatePart(textproto.MIMEHeader{
		"Content-Type":              {contentType},
		"Content-Transfer-Encoding": {"quoted-printable"},
	})
	if err != nil {
		return fmt.Errorf("creating %s part: %w", contentType, err)
	}
	return writeQuotedPrintable(part, body)
}

func writeQuotedPrintable(w interface{ Write([]byte) (int, error) }, s string) error {
	qw := quotedprintable.NewWriter(w)
	if _, err := qw.Write([]byte(s)); err != nil {
		return fmt.Errorf("encoding quoted-printable: %w", err)
	}
	if err := qw.Close(); err != nil {
		return fmt.Errorf("closing quoted-printable: %w", err)
	}
	return nil
}

func writeAttachmentPart(mw *multipart.Writer, att Attachment) error {
	ct := strings.TrimSpace(att.ContentType)
	if ct == "" {
		ct = "application/pdf"
	}
	part, err := mw.CreatePart(textproto.MIMEHeader{
		"Content-Type":              {mime.FormatMediaType(ct, map[string]string{"name": att.Filename})},
		"Content-Disposition":       {mime.FormatMediaType("attachment", map[string]string{"filename": att.Filename})},
		"Content-Transfer-Encoding": {"base64"},
	})
	if err != nil {
		return fmt.Errorf("creating attachment part %q: %w", att.Filename, err)
	}
	encoded := base64.StdEncoding.EncodeToString(att.Data)
	const lineLen = 76
	for i := 0; i < len(encoded); i += lineLen {
		end := min(i+lineLen, len(encoded))
		if _, err := part.Write([]byte(encoded[i:end] + "\r\n")); err != nil {
			return fmt.Errorf("writing attachment %q: %w", att.Filename, err)
		}
	}
	return nil
}

// applyFallbackLinks appends a note and download links to text and HTML bodies when
// attachments are omitted due to the size cap. If all fallback link URLs are already
// present in a body, it appends only the size-limit note so links are not duplicated.
func applyFallbackLinks(textBody, htmlBody string, links []Link) (string, string) {
	if len(links) == 0 {
		return textBody, htmlBody
	}
	const note = "Attachments were omitted because they exceeded the email size limit."

	if textBody != "" {
		allPresent := true
		for _, l := range links {
			if !strings.Contains(textBody, l.URL) {
				allPresent = false
				break
			}
		}
		var b strings.Builder
		b.WriteString(strings.TrimRight(textBody, "\r\n"))
		b.WriteString("\n\n")
		b.WriteString(note)
		if !allPresent {
			b.WriteString("\nDownload your files here:\n")
			for _, l := range links {
				label := l.Label
				if label == "" {
					label = "Download"
				}
				fmt.Fprintf(&b, "- %s: %s\n", label, l.URL)
			}
		} else {
			b.WriteString("\n")
		}
		textBody = b.String()
	}

	if htmlBody != "" {
		allPresent := true
		for _, l := range links {
			if !strings.Contains(htmlBody, l.URL) && !strings.Contains(htmlBody, html.EscapeString(l.URL)) {
				allPresent = false
				break
			}
		}
		var block strings.Builder
		block.WriteString(`<div style="margin-top:20px;padding:12px 16px;background-color:#f4f4f5;border-radius:6px;font-size:14px;color:#3f3f46;">`)
		block.WriteString(`<p style="margin:0 0 8px 0;">`)
		block.WriteString(html.EscapeString(note))
		block.WriteString(`</p>`)
		if !allPresent {
			block.WriteString(`<ul style="margin:0;padding-left:20px;">`)
			for _, l := range links {
				label := l.Label
				if label == "" {
					label = l.URL
				}
				fmt.Fprintf(&block, `<li style="margin:4px 0;"><a href="%s" style="color:#18181b;">%s</a></li>`,
					html.EscapeString(l.URL), html.EscapeString(label))
			}
			block.WriteString(`</ul>`)
		}
		block.WriteString(`</div>`)

		if idx := strings.LastIndex(strings.ToLower(htmlBody), "</body>"); idx >= 0 {
			htmlBody = htmlBody[:idx] + block.String() + htmlBody[idx:]
		} else {
			htmlBody += block.String()
		}
	}

	return textBody, htmlBody
}

func encodeHeaderValue(s string) string {
	// Always RFC 2047 Q-encode if non-ASCII or if the raw value looks like an encoded-word.
	needsEncode := strings.Contains(s, "=?")
	if !needsEncode {
		for i := 0; i < len(s); i++ {
			if s[i] < 0x20 || s[i] > 0x7e {
				needsEncode = true
				break
			}
		}
	}
	if !needsEncode {
		return s
	}
	return mime.QEncoding.Encode("utf-8", s)
}

func generateMessageID(domain string, now time.Time) (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generating message-id: %w", err)
	}
	return fmt.Sprintf("<%d.%s@%s>", now.UnixNano(), hex.EncodeToString(b[:]), domain), nil
}

func rejectHeaderInjection(field, value string) error {
	if strings.ContainsAny(value, "\r\n\x00") {
		return fmt.Errorf("%w: %s", ErrHeaderInjection, field)
	}
	return nil
}

func validateEmail(email string) error {
	if err := rejectHeaderInjection("email", email); err != nil {
		return err
	}
	if email == "" {
		return fmt.Errorf("%w: email address is empty", ErrInvalidMessage)
	}
	if strings.ContainsAny(email, " \t<>(),;\"") {
		return fmt.Errorf("%w: email address %q must be a bare address", ErrInvalidMessage, email)
	}
	parsed, err := netmail.ParseAddress(email)
	if err != nil || parsed.Address != email || parsed.Name != "" {
		return fmt.Errorf("%w: invalid email address", ErrInvalidMessage)
	}
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" || domain == "" || strings.Contains(domain, "@") {
		return fmt.Errorf("%w: invalid email address", ErrInvalidMessage)
	}
	return nil
}

func emailDomain(email string) string {
	_, d, _ := strings.Cut(email, "@")
	return d
}

func validateDomain(domain string) error {
	if err := rejectHeaderInjection("domain", domain); err != nil {
		return err
	}
	if domain == "" || strings.ContainsAny(domain, " \t<>@,;:/\\") {
		return fmt.Errorf("%w: invalid message-id domain", ErrInvalidMessage)
	}
	return nil
}

func validateAttachmentMeta(filename, contentType string) error {
	if err := rejectHeaderInjection("filename", filename); err != nil {
		return err
	}
	if strings.TrimSpace(filename) == "" {
		return fmt.Errorf("%w: attachment filename is empty", ErrInvalidMessage)
	}
	if strings.ContainsAny(filename, "/\\") {
		return fmt.Errorf("%w: attachment filename must not contain path separators", ErrInvalidMessage)
	}
	if contentType != "" {
		if err := rejectHeaderInjection("content_type", contentType); err != nil {
			return err
		}
		if _, _, err := mime.ParseMediaType(contentType); err != nil {
			return fmt.Errorf("%w: invalid content type: %w", ErrInvalidMessage, err)
		}
	}
	return nil
}

func validateHTTPURL(raw string) error {
	if err := rejectHeaderInjection("url", raw); err != nil {
		return err
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%w: url must be an absolute http(s) URL", ErrInvalidMessage)
	}
	return nil
}
