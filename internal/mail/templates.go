package mail

import (
	"bytes"
	"embed"
	"fmt"
	htmltemplate "html/template"
	"regexp"
	"strings"
	"sync"
	texttemplate "text/template"
	"time"
)

//go:embed templates/*.html templates/*.txt
var templateFS embed.FS

// Email kind constants matching each built-in template.
const (
	KindSigningRequest  = "signing_request"
	KindReminder        = "reminder"
	KindSignerCompleted = "signer_completed"
	KindAllCompleted    = "all_completed"
	KindDeclined        = "declined"
	KindVoided          = "voided"
	KindExpired         = "expired"
	KindSignInLink      = "sign_in_link"
	KindInvite          = "invite"
)

// Default branding values.
const (
	DefaultProductName = "VisiSign"
	DefaultAccentColor = "#18181b"
)

var hexColorRe = regexp.MustCompile(`^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$`)

// Branding controls the product name, optional organisation name, and optional accent colour.
type Branding struct {
	ProductName      string // defaults to "VisiSign"
	OrganizationName string // optional
	AccentColor      string // optional hex colour (#RGB or #RRGGBB); defaults to "#18181b"
}

type resolvedBrand struct {
	ProductName      string
	OrganizationName string
	AccentColorCSS   htmltemplate.CSS
	HeaderTitle      string
	FooterText       string
}

func resolveBrand(b Branding) resolvedBrand {
	product := strings.TrimSpace(b.ProductName)
	if product == "" {
		product = DefaultProductName
	}
	org := strings.TrimSpace(b.OrganizationName)
	color := strings.TrimSpace(b.AccentColor)
	if !hexColorRe.MatchString(color) {
		color = DefaultAccentColor
	}
	header := product
	footer := fmt.Sprintf("Sent by %s.", product)
	if org != "" {
		header = org
		footer = fmt.Sprintf("Sent via %s on behalf of %s.", product, org)
	}
	return resolvedBrand{
		ProductName:      product,
		OrganizationName: org,
		AccentColorCSS:   htmltemplate.CSS(color),
		HeaderTitle:      header,
		FooterText:       footer,
	}
}

type templatePair struct {
	html *htmltemplate.Template
	text *texttemplate.Template
}

var (
	templatesOnce sync.Once
	templatesMap  map[string]templatePair
	templatesErr  error
)

var allTemplateKinds = []string{
	KindSigningRequest,
	KindReminder,
	KindSignerCompleted,
	KindAllCompleted,
	KindDeclined,
	KindVoided,
	KindExpired,
	KindSignInLink,
	KindInvite,
}

func loadTemplates() (map[string]templatePair, error) {
	templatesOnce.Do(func() {
		m := make(map[string]templatePair, len(allTemplateKinds))
		for _, kind := range allTemplateKinds {
			ht, err := htmltemplate.ParseFS(templateFS, "templates/layout.html", "templates/"+kind+".html")
			if err != nil {
				templatesErr = fmt.Errorf("mail: parsing html template %s: %w", kind, err)
				return
			}
			tt, err := texttemplate.ParseFS(templateFS, "templates/layout.txt", "templates/"+kind+".txt")
			if err != nil {
				templatesErr = fmt.Errorf("mail: parsing text template %s: %w", kind, err)
				return
			}
			m[kind] = templatePair{html: ht, text: tt}
		}
		templatesMap = m
	})
	return templatesMap, templatesErr
}

func renderTemplate(kind string, data any) (string, string, error) {
	m, err := loadTemplates()
	if err != nil {
		return "", "", err
	}
	pair, ok := m[kind]
	if !ok {
		return "", "", fmt.Errorf("mail: unknown template kind %q", kind)
	}
	var textBuf bytes.Buffer
	if err := pair.text.ExecuteTemplate(&textBuf, "layout", data); err != nil {
		return "", "", fmt.Errorf("mail: rendering text template %s: %w", kind, err)
	}
	var htmlBuf bytes.Buffer
	if err := pair.html.ExecuteTemplate(&htmlBuf, "layout", data); err != nil {
		return "", "", fmt.Errorf("mail: rendering html template %s: %w", kind, err)
	}
	return textBuf.String(), htmlBuf.String(), nil
}

func formatDate(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2 January 2006 at 15:04 UTC")
}

func formatDuration(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	if d >= time.Hour && d%time.Hour == 0 {
		h := int(d / time.Hour)
		if h == 1 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", h)
	}
	if d >= time.Minute {
		m := int(d.Round(time.Minute) / time.Minute)
		if m <= 1 {
			return "1 minute"
		}
		return fmt.Sprintf("%d minutes", m)
	}
	s := int(d / time.Second)
	if s <= 1 {
		return "1 second"
	}
	return fmt.Sprintf("%d seconds", s)
}

func recipientGreeting(a Address) string {
	if name := strings.TrimSpace(a.Name); name != "" {
		return "Hi " + name + ","
	}
	return "Hello,"
}

// SigningRequestData holds fields for the signing request email.
type SigningRequestData struct {
	To            Address
	From          Address
	ReplyTo       *Address
	Branding      Branding
	SenderName    string
	SenderEmail   string
	DocumentTitle string
	Message       string
	SigningURL    string
	ExpiresAt     time.Time
}

// SigningRequest builds the signing request email sent to a signer.
func SigningRequest(d SigningRequestData) (Message, error) {
	if err := validateHTTPURL(d.SigningURL); err != nil {
		return Message{}, fmt.Errorf("mail: signing request: %w", err)
	}
	if strings.TrimSpace(d.DocumentTitle) == "" {
		return Message{}, fmt.Errorf("mail: signing request: %w: document title is required", ErrInvalidMessage)
	}
	brand := resolveBrand(d.Branding)
	subject := "Please sign: " + strings.TrimSpace(d.DocumentTitle)

	view := struct {
		Subject       string
		Brand         resolvedBrand
		Greeting      string
		SenderName    string
		SenderEmail   string
		DocumentTitle string
		Message       string
		SigningURL    string
		ExpiresAt     string
	}{
		Subject:       subject,
		Brand:         brand,
		Greeting:      recipientGreeting(d.To),
		SenderName:    strings.TrimSpace(d.SenderName),
		SenderEmail:   strings.TrimSpace(d.SenderEmail),
		DocumentTitle: strings.TrimSpace(d.DocumentTitle),
		Message:       strings.TrimSpace(d.Message),
		SigningURL:    d.SigningURL,
		ExpiresAt:     formatDate(d.ExpiresAt),
	}
	textBody, htmlBody, err := renderTemplate(KindSigningRequest, view)
	if err != nil {
		return Message{}, err
	}
	msg := Message{
		Kind:    KindSigningRequest,
		From:    d.From,
		To:      d.To,
		ReplyTo: d.ReplyTo,
		Subject: subject,
		Text:    textBody,
		HTML:    htmlBody,
	}
	if err := msg.ValidateHeaders(false); err != nil {
		return Message{}, err
	}
	return msg, nil
}

// ReminderData holds fields for a signing reminder email.
type ReminderData struct {
	To            Address
	From          Address
	ReplyTo       *Address
	Branding      Branding
	SenderName    string
	DocumentTitle string
	Message       string
	SigningURL    string
	ExpiresAt     time.Time
}

// Reminder builds the reminder email sent to a signer who has not signed yet.
func Reminder(d ReminderData) (Message, error) {
	if err := validateHTTPURL(d.SigningURL); err != nil {
		return Message{}, fmt.Errorf("mail: reminder: %w", err)
	}
	if strings.TrimSpace(d.DocumentTitle) == "" {
		return Message{}, fmt.Errorf("mail: reminder: %w: document title is required", ErrInvalidMessage)
	}
	brand := resolveBrand(d.Branding)
	subject := "Reminder: please sign " + strings.TrimSpace(d.DocumentTitle)

	view := struct {
		Subject       string
		Brand         resolvedBrand
		Greeting      string
		SenderName    string
		DocumentTitle string
		Message       string
		SigningURL    string
		ExpiresAt     string
	}{
		Subject:       subject,
		Brand:         brand,
		Greeting:      recipientGreeting(d.To),
		SenderName:    strings.TrimSpace(d.SenderName),
		DocumentTitle: strings.TrimSpace(d.DocumentTitle),
		Message:       strings.TrimSpace(d.Message),
		SigningURL:    d.SigningURL,
		ExpiresAt:     formatDate(d.ExpiresAt),
	}
	textBody, htmlBody, err := renderTemplate(KindReminder, view)
	if err != nil {
		return Message{}, err
	}
	msg := Message{
		Kind:    KindReminder,
		From:    d.From,
		To:      d.To,
		ReplyTo: d.ReplyTo,
		Subject: subject,
		Text:    textBody,
		HTML:    htmlBody,
	}
	if err := msg.ValidateHeaders(false); err != nil {
		return Message{}, err
	}
	return msg, nil
}

// SignerCompletedData holds fields for the confirmation sent to a signer after they sign.
type SignerCompletedData struct {
	To               Address
	From             Address
	ReplyTo          *Address
	Branding         Branding
	DocumentTitle    string
	SignedAt         time.Time
	WaitingForOthers bool
}

// SignerCompleted builds the confirmation email sent to a signer when they finish signing.
func SignerCompleted(d SignerCompletedData) (Message, error) {
	if strings.TrimSpace(d.DocumentTitle) == "" {
		return Message{}, fmt.Errorf("mail: signer completed: %w: document title is required", ErrInvalidMessage)
	}
	brand := resolveBrand(d.Branding)
	subject := "You signed: " + strings.TrimSpace(d.DocumentTitle)

	view := struct {
		Subject          string
		Brand            resolvedBrand
		Greeting         string
		DocumentTitle    string
		SignedAt         string
		WaitingForOthers bool
	}{
		Subject:          subject,
		Brand:            brand,
		Greeting:         recipientGreeting(d.To),
		DocumentTitle:    strings.TrimSpace(d.DocumentTitle),
		SignedAt:         formatDate(d.SignedAt),
		WaitingForOthers: d.WaitingForOthers,
	}
	textBody, htmlBody, err := renderTemplate(KindSignerCompleted, view)
	if err != nil {
		return Message{}, err
	}
	msg := Message{
		Kind:    KindSignerCompleted,
		From:    d.From,
		To:      d.To,
		ReplyTo: d.ReplyTo,
		Subject: subject,
		Text:    textBody,
		HTML:    htmlBody,
	}
	if err := msg.ValidateHeaders(false); err != nil {
		return Message{}, err
	}
	return msg, nil
}

// AllCompletedData holds fields for the completion email sent to the sender and all signers.
// Callers may supply inline Attachments or outbox BlobAttachments along with DocumentURL and
// CertificateURL. If attachment sizes exceed MaxAttachmentBytes (default 7 MiB), attachments
// are omitted and the email falls back to links.
type AllCompletedData struct {
	To                 Address
	From               Address
	ReplyTo            *Address
	Branding           Branding
	DocumentTitle      string
	CompletedAt        time.Time
	DocumentURL        string
	CertificateURL     string
	Attachments        []Attachment
	BlobAttachments    []BlobAttachment
	MaxAttachmentBytes int64
}

// AllCompleted builds the completion email sent to the sender and every signer.
func AllCompleted(d AllCompletedData) (Message, error) {
	if strings.TrimSpace(d.DocumentTitle) == "" {
		return Message{}, fmt.Errorf("mail: all completed: %w: document title is required", ErrInvalidMessage)
	}
	if d.DocumentURL != "" {
		if err := validateHTTPURL(d.DocumentURL); err != nil {
			return Message{}, fmt.Errorf("mail: all completed: document url: %w", err)
		}
	}
	if d.CertificateURL != "" {
		if err := validateHTTPURL(d.CertificateURL); err != nil {
			return Message{}, fmt.Errorf("mail: all completed: certificate url: %w", err)
		}
	}

	var fallbackLinks []Link
	if d.DocumentURL != "" {
		fallbackLinks = append(fallbackLinks, Link{Label: "Download signed PDF", URL: d.DocumentURL})
	}
	if d.CertificateURL != "" {
		fallbackLinks = append(fallbackLinks, Link{Label: "Download completion certificate", URL: d.CertificateURL})
	}

	maxBytes := d.MaxAttachmentBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxAttachmentBytes
	}

	attachments := d.Attachments
	blobAttachments := d.BlobAttachments
	hasAttachments := len(attachments) > 0 || len(blobAttachments) > 0
	attachmentsOmitted := false

	if hasAttachments {
		var knownTotal int64
		for _, a := range attachments {
			knownTotal += int64(len(a.Data))
		}
		for _, b := range blobAttachments {
			if b.Size > 0 {
				knownTotal += b.Size
			}
		}
		if knownTotal > maxBytes {
			if len(fallbackLinks) == 0 {
				return Message{}, fmt.Errorf("mail: all completed: %w: %d bytes exceeds limit of %d bytes", ErrAttachmentTooLarge, knownTotal, maxBytes)
			}
			attachments = nil
			blobAttachments = nil
			hasAttachments = false
			attachmentsOmitted = true
		}
	}

	brand := resolveBrand(d.Branding)
	subject := "Completed: " + strings.TrimSpace(d.DocumentTitle)

	view := struct {
		Subject            string
		Brand              resolvedBrand
		Greeting           string
		DocumentTitle      string
		CompletedAt        string
		DocumentURL        string
		CertificateURL     string
		HasAttachments     bool
		AttachmentsOmitted bool
	}{
		Subject:            subject,
		Brand:              brand,
		Greeting:           recipientGreeting(d.To),
		DocumentTitle:      strings.TrimSpace(d.DocumentTitle),
		CompletedAt:        formatDate(d.CompletedAt),
		DocumentURL:        d.DocumentURL,
		CertificateURL:     d.CertificateURL,
		HasAttachments:     hasAttachments,
		AttachmentsOmitted: attachmentsOmitted,
	}
	textBody, htmlBody, err := renderTemplate(KindAllCompleted, view)
	if err != nil {
		return Message{}, err
	}
	msg := Message{
		Kind:            KindAllCompleted,
		From:            d.From,
		To:              d.To,
		ReplyTo:         d.ReplyTo,
		Subject:         subject,
		Text:            textBody,
		HTML:            htmlBody,
		Attachments:     attachments,
		BlobAttachments: blobAttachments,
		FallbackLinks:   fallbackLinks,
	}
	if err := msg.ValidateHeaders(false); err != nil {
		return Message{}, err
	}
	return msg, nil
}

// DeclinedData holds fields for the notification sent to the sender when a signer declines.
type DeclinedData struct {
	To            Address
	From          Address
	ReplyTo       *Address
	Branding      Branding
	DocumentTitle string
	SignerName    string
	SignerEmail   string
	Reason        string
	DeclinedAt    time.Time
	EnvelopeURL   string
}

// Declined builds the notification email sent to the sender when a signer declines.
func Declined(d DeclinedData) (Message, error) {
	if strings.TrimSpace(d.DocumentTitle) == "" {
		return Message{}, fmt.Errorf("mail: declined: %w: document title is required", ErrInvalidMessage)
	}
	if d.EnvelopeURL != "" {
		if err := validateHTTPURL(d.EnvelopeURL); err != nil {
			return Message{}, fmt.Errorf("mail: declined: envelope url: %w", err)
		}
	}
	brand := resolveBrand(d.Branding)
	subject := "Declined: " + strings.TrimSpace(d.DocumentTitle)

	signer := strings.TrimSpace(d.SignerName)
	if signer == "" {
		signer = strings.TrimSpace(d.SignerEmail)
	}
	if signer == "" {
		signer = "A signer"
	}

	view := struct {
		Subject       string
		Brand         resolvedBrand
		Greeting      string
		DocumentTitle string
		Signer        string
		SignerEmail   string
		ShowEmail     bool
		Reason        string
		DeclinedAt    string
		EnvelopeURL   string
	}{
		Subject:       subject,
		Brand:         brand,
		Greeting:      recipientGreeting(d.To),
		DocumentTitle: strings.TrimSpace(d.DocumentTitle),
		Signer:        signer,
		SignerEmail:   strings.TrimSpace(d.SignerEmail),
		ShowEmail:     strings.TrimSpace(d.SignerName) != "" && strings.TrimSpace(d.SignerEmail) != "",
		Reason:        strings.TrimSpace(d.Reason),
		DeclinedAt:    formatDate(d.DeclinedAt),
		EnvelopeURL:   d.EnvelopeURL,
	}
	textBody, htmlBody, err := renderTemplate(KindDeclined, view)
	if err != nil {
		return Message{}, err
	}
	msg := Message{
		Kind:    KindDeclined,
		From:    d.From,
		To:      d.To,
		ReplyTo: d.ReplyTo,
		Subject: subject,
		Text:    textBody,
		HTML:    htmlBody,
	}
	if err := msg.ValidateHeaders(false); err != nil {
		return Message{}, err
	}
	return msg, nil
}

// VoidedData holds fields for the notification sent to signers when an envelope is voided.
type VoidedData struct {
	To            Address
	From          Address
	ReplyTo       *Address
	Branding      Branding
	SenderName    string
	DocumentTitle string
	Reason        string
	VoidedAt      time.Time
}

// Voided builds the notification email sent to signers when an envelope is voided.
func Voided(d VoidedData) (Message, error) {
	if strings.TrimSpace(d.DocumentTitle) == "" {
		return Message{}, fmt.Errorf("mail: voided: %w: document title is required", ErrInvalidMessage)
	}
	brand := resolveBrand(d.Branding)
	subject := "Voided: " + strings.TrimSpace(d.DocumentTitle)

	view := struct {
		Subject       string
		Brand         resolvedBrand
		Greeting      string
		SenderName    string
		DocumentTitle string
		Reason        string
		VoidedAt      string
	}{
		Subject:       subject,
		Brand:         brand,
		Greeting:      recipientGreeting(d.To),
		SenderName:    strings.TrimSpace(d.SenderName),
		DocumentTitle: strings.TrimSpace(d.DocumentTitle),
		Reason:        strings.TrimSpace(d.Reason),
		VoidedAt:      formatDate(d.VoidedAt),
	}
	textBody, htmlBody, err := renderTemplate(KindVoided, view)
	if err != nil {
		return Message{}, err
	}
	msg := Message{
		Kind:    KindVoided,
		From:    d.From,
		To:      d.To,
		ReplyTo: d.ReplyTo,
		Subject: subject,
		Text:    textBody,
		HTML:    htmlBody,
	}
	if err := msg.ValidateHeaders(false); err != nil {
		return Message{}, err
	}
	return msg, nil
}

// ExpiredData holds fields for the notification sent when an envelope expires.
type ExpiredData struct {
	To            Address
	From          Address
	ReplyTo       *Address
	Branding      Branding
	DocumentTitle string
	ExpiredAt     time.Time
	EnvelopeURL   string
}

// Expired builds the notification email sent when an envelope expires before completion.
func Expired(d ExpiredData) (Message, error) {
	if strings.TrimSpace(d.DocumentTitle) == "" {
		return Message{}, fmt.Errorf("mail: expired: %w: document title is required", ErrInvalidMessage)
	}
	if d.EnvelopeURL != "" {
		if err := validateHTTPURL(d.EnvelopeURL); err != nil {
			return Message{}, fmt.Errorf("mail: expired: envelope url: %w", err)
		}
	}
	brand := resolveBrand(d.Branding)
	subject := "Expired: " + strings.TrimSpace(d.DocumentTitle)

	view := struct {
		Subject       string
		Brand         resolvedBrand
		Greeting      string
		DocumentTitle string
		ExpiredAt     string
		EnvelopeURL   string
	}{
		Subject:       subject,
		Brand:         brand,
		Greeting:      recipientGreeting(d.To),
		DocumentTitle: strings.TrimSpace(d.DocumentTitle),
		ExpiredAt:     formatDate(d.ExpiredAt),
		EnvelopeURL:   d.EnvelopeURL,
	}
	textBody, htmlBody, err := renderTemplate(KindExpired, view)
	if err != nil {
		return Message{}, err
	}
	msg := Message{
		Kind:    KindExpired,
		From:    d.From,
		To:      d.To,
		ReplyTo: d.ReplyTo,
		Subject: subject,
		Text:    textBody,
		HTML:    htmlBody,
	}
	if err := msg.ValidateHeaders(false); err != nil {
		return Message{}, err
	}
	return msg, nil
}

// SignInLinkData holds fields for an emailed sign-in link.
type SignInLinkData struct {
	To        Address
	From      Address
	Branding  Branding
	SignInURL string
	ExpiresIn time.Duration
	ExpiresAt time.Time
}

// SignInLink builds the email containing a one-time sign-in link.
func SignInLink(d SignInLinkData) (Message, error) {
	if err := validateHTTPURL(d.SignInURL); err != nil {
		return Message{}, fmt.Errorf("mail: sign-in link: %w", err)
	}
	brand := resolveBrand(d.Branding)
	subject := "Sign in to " + brand.HeaderTitle

	view := struct {
		Subject   string
		Brand     resolvedBrand
		Greeting  string
		SignInURL string
		ExpiresIn string
		ExpiresAt string
	}{
		Subject:   subject,
		Brand:     brand,
		Greeting:  recipientGreeting(d.To),
		SignInURL: d.SignInURL,
		ExpiresIn: formatDuration(d.ExpiresIn),
		ExpiresAt: formatDate(d.ExpiresAt),
	}
	textBody, htmlBody, err := renderTemplate(KindSignInLink, view)
	if err != nil {
		return Message{}, err
	}
	msg := Message{
		Kind:    KindSignInLink,
		From:    d.From,
		To:      d.To,
		Subject: subject,
		Text:    textBody,
		HTML:    htmlBody,
	}
	if err := msg.ValidateHeaders(false); err != nil {
		return Message{}, err
	}
	return msg, nil
}

// InviteData holds fields for an organisation invitation email.
type InviteData struct {
	To          Address
	From        Address
	ReplyTo     *Address
	Branding    Branding
	InviterName string
	Role        string
	AcceptURL   string
	ExpiresAt   time.Time
}

// Invite builds the invitation email sent when an admin invites a user.
func Invite(d InviteData) (Message, error) {
	if err := validateHTTPURL(d.AcceptURL); err != nil {
		return Message{}, fmt.Errorf("mail: invite: %w", err)
	}
	brand := resolveBrand(d.Branding)
	subject := "You're invited to " + brand.HeaderTitle

	view := struct {
		Subject     string
		Brand       resolvedBrand
		Greeting    string
		InviterName string
		Role        string
		AcceptURL   string
		ExpiresAt   string
	}{
		Subject:     subject,
		Brand:       brand,
		Greeting:    recipientGreeting(d.To),
		InviterName: strings.TrimSpace(d.InviterName),
		Role:        strings.TrimSpace(d.Role),
		AcceptURL:   d.AcceptURL,
		ExpiresAt:   formatDate(d.ExpiresAt),
	}
	textBody, htmlBody, err := renderTemplate(KindInvite, view)
	if err != nil {
		return Message{}, err
	}
	msg := Message{
		Kind:    KindInvite,
		From:    d.From,
		To:      d.To,
		ReplyTo: d.ReplyTo,
		Subject: subject,
		Text:    textBody,
		HTML:    htmlBody,
	}
	if err := msg.ValidateHeaders(false); err != nil {
		return Message{}, err
	}
	return msg, nil
}
