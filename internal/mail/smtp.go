package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/config"
)

// DefaultSMTPTimeout bounds a single SMTP send attempt from dial through QUIT.
const DefaultSMTPTimeout = 30 * time.Second

// Errors returned by SMTPTransport.
var (
	ErrSTARTTLSRequired = errors.New("mail: smtp server does not offer STARTTLS")
	ErrAuthRequiresTLS  = errors.New("mail: refusing SMTP AUTH PLAIN without TLS")
)

// SMTPError represents a 4xx or 5xx SMTP status returned by the mail server.
// Its Message is sanitized so it never carries secrets or multi-line injections.
type SMTPError struct {
	Code    int
	Message string
}

// Error formats the SMTP error.
func (e *SMTPError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("smtp status %d", e.Code)
	}
	return fmt.Sprintf("smtp status %d: %s", e.Code, e.Message)
}

// Permanent reports whether the SMTP error is a permanent 5xx failure that must not be retried.
func (e *SMTPError) Permanent() bool { return e.Code >= 500 && e.Code <= 599 }

// Temporary reports whether the SMTP error is a transient 4xx failure that may be retried.
func (e *SMTPError) Temporary() bool { return e.Code >= 400 && e.Code <= 499 }

// SMTPConfig configures SMTPTransport.
type SMTPConfig struct {
	Host     string
	Port     int // defaults to 587; port 465 enables implicit TLS
	User     string
	Password config.Secret
	From     Address // default From header used when Message.From is empty
	Domain   string  // domain for Message-ID and EHLO; defaults to From's domain

	// ImplicitTLS connects directly over TLS (enabled automatically when Port == 465).
	ImplicitTLS bool
	// RequireTLS forces STARTTLS even when Host is localhost/127.0.0.1/::1.
	// For all non-localhost hosts, TLS (implicit TLS or STARTTLS) is always required.
	RequireTLS bool
	// TLSConfig optionally customises TLS verification (e.g. RootCAs in tests).
	// MinVersion is always clamped to at least TLS 1.2.
	TLSConfig *tls.Config
	// Timeout bounds one SMTP delivery attempt. Zero uses DefaultSMTPTimeout.
	Timeout time.Duration
	// MaxAttachmentBytes caps total raw attachment bytes. Zero uses DefaultMaxAttachmentBytes.
	MaxAttachmentBytes int64
	// DialContext optionally replaces net.Dialer.DialContext (intended for tests).
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// Now optionally overrides the clock for Message Date headers (intended for tests).
	Now func() time.Time
}

// SMTPConfigFrom converts config.Mail into an SMTPConfig.
func SMTPConfigFrom(cfg config.Mail) (SMTPConfig, error) {
	var from Address
	if strings.TrimSpace(cfg.From) != "" {
		var err error
		from, err = ParseAddress(cfg.From)
		if err != nil {
			return SMTPConfig{}, fmt.Errorf("parsing mail.from: %w", err)
		}
	}
	return SMTPConfig{
		Host:     cfg.SMTPHost,
		Port:     cfg.SMTPPort,
		User:     cfg.SMTPUser,
		Password: cfg.SMTPPassword,
		From:     from,
	}, nil
}

// SMTPTransport delivers email over SMTP (including Amazon SES SMTP).
// It enforces STARTTLS for all non-localhost hosts, uses implicit TLS on port 465,
// and never sends AUTH PLAIN without TLS.
type SMTPTransport struct {
	cfg     SMTPConfig
	timeout time.Duration
	dialer  *net.Dialer
}

// NewSMTP validates cfg and returns an SMTPTransport.
func NewSMTP(cfg SMTPConfig) (*SMTPTransport, error) {
	cfg.Host = strings.TrimSpace(cfg.Host)
	if cfg.Host == "" {
		return nil, errors.New("mail: smtp host is required")
	}
	if err := rejectHeaderInjection("smtp host", cfg.Host); err != nil {
		return nil, err
	}
	if cfg.Port == 0 {
		cfg.Port = 587
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return nil, fmt.Errorf("mail: invalid smtp port %d", cfg.Port)
	}
	if err := rejectHeaderInjection("smtp user", cfg.User); err != nil {
		return nil, err
	}
	if (cfg.User == "") != (cfg.Password.Reveal() == "") {
		return nil, errors.New("mail: smtp user and password must be set together")
	}
	if !cfg.From.IsZero() {
		if err := cfg.From.Validate("from"); err != nil {
			return nil, err
		}
	}
	if cfg.Domain != "" {
		if err := validateDomain(cfg.Domain); err != nil {
			return nil, err
		}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultSMTPTimeout
	}
	if cfg.TLSConfig != nil {
		cfg.TLSConfig = cfg.TLSConfig.Clone()
	}
	return &SMTPTransport{
		cfg:     cfg,
		timeout: timeout,
		dialer:  &net.Dialer{Timeout: timeout},
	}, nil
}

// Send builds the MIME message and delivers it over SMTP.
func (t *SMTPTransport) Send(ctx context.Context, msg Message) error {
	from := msg.From
	if from.IsZero() {
		from = t.cfg.From
	}
	domain := t.cfg.Domain
	if domain == "" && from.Email != "" {
		domain = emailDomain(from.Email)
	}

	raw, err := BuildMIME(msg, BuildOptions{
		DefaultFrom:        t.cfg.From,
		Domain:             domain,
		MaxAttachmentBytes: t.cfg.MaxAttachmentBytes,
		Now:                t.cfg.Now,
	})
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()

	addr := net.JoinHostPort(t.cfg.Host, strconv.Itoa(t.cfg.Port))
	dialFn := t.cfg.DialContext
	if dialFn == nil {
		dialFn = t.dialer.DialContext
	}

	rawConn, err := dialFn(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("mail: dialing smtp %s: %w", addr, err)
	}

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(t.timeout)
	}
	_ = rawConn.SetDeadline(deadline)

	// Abort any blocked read/write immediately if ctx is cancelled.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = rawConn.Close()
		case <-done:
		}
	}()

	tlsCfg := t.tlsConfig()
	implicitTLS := t.cfg.ImplicitTLS || t.cfg.Port == 465

	conn := rawConn
	tlsActive := false
	if implicitTLS {
		tlsConn := tls.Client(rawConn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return fmt.Errorf("mail: smtp implicit TLS handshake: %w", err)
		}
		conn = tlsConn
		tlsActive = true
	}

	client, err := smtp.NewClient(conn, t.cfg.Host)
	if err != nil {
		_ = conn.Close()
		return wrapSMTPError("connecting to smtp", err)
	}
	closed := false
	closeClient := func() {
		if !closed {
			closed = true
			_ = client.Close()
		}
	}
	defer closeClient()

	helo := domain
	if helo == "" {
		helo = "localhost"
	}
	if err := client.Hello(helo); err != nil {
		return wrapSMTPError("smtp EHLO", err)
	}

	if !implicitTLS {
		hasSTARTTLS, _ := client.Extension("STARTTLS")
		needTLS := !isLocalhost(t.cfg.Host) || t.cfg.RequireTLS
		if hasSTARTTLS {
			if err := client.StartTLS(tlsCfg); err != nil {
				return wrapSMTPError("smtp STARTTLS", err)
			}
			tlsActive = true
		} else if needTLS {
			return ErrSTARTTLSRequired
		}
	}

	if t.cfg.User != "" || t.cfg.Password.Reveal() != "" {
		if !tlsActive {
			return ErrAuthRequiresTLS
		}
		auth := plainAuthTLSOnly{
			user:     t.cfg.User,
			password: t.cfg.Password.Reveal(),
			host:     t.cfg.Host,
		}
		if err := client.Auth(auth); err != nil {
			return wrapSMTPError("smtp auth", err)
		}
	}

	if err := client.Mail(from.Email); err != nil {
		return wrapSMTPError("smtp MAIL FROM", err)
	}
	if err := client.Rcpt(msg.To.Email); err != nil {
		return wrapSMTPError("smtp RCPT TO", err)
	}
	w, err := client.Data()
	if err != nil {
		return wrapSMTPError("smtp DATA", err)
	}
	if _, err := w.Write(raw); err != nil {
		_ = w.Close()
		return wrapSMTPError("smtp writing message", err)
	}
	if err := w.Close(); err != nil {
		return wrapSMTPError("smtp finishing message", err)
	}

	// Message has been accepted by the server (250 OK). Best-effort QUIT.
	closed = true
	_ = client.Quit()
	return nil
}

func (t *SMTPTransport) tlsConfig() *tls.Config {
	var cfg *tls.Config
	if t.cfg.TLSConfig != nil {
		cfg = t.cfg.TLSConfig.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if cfg.ServerName == "" {
		cfg.ServerName = t.cfg.Host
	}
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	return cfg
}

type plainAuthTLSOnly struct {
	user     string
	password string
	host     string
}

func (a plainAuthTLSOnly) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS {
		return "", nil, ErrAuthRequiresTLS
	}
	if server.Name != a.host {
		return "", nil, errors.New("mail: smtp server hostname mismatch during auth")
	}
	resp := []byte("\x00" + a.user + "\x00" + a.password)
	return "PLAIN", resp, nil
}

func (a plainAuthTLSOnly) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("mail: unexpected smtp auth challenge")
	}
	return nil, nil
}

func wrapSMTPError(op string, err error) error {
	if err == nil {
		return nil
	}
	var te *textproto.Error
	if errors.As(err, &te) {
		return fmt.Errorf("%s: %w", op, &SMTPError{
			Code:    te.Code,
			Message: sanitizeErrorText(te.Msg, 256),
		})
	}
	return fmt.Errorf("%s: %w", op, err)
}

func isLocalhost(host string) bool {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func sanitizeErrorText(s string, maxLen int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.Join(strings.Fields(s), " ")
	if maxLen > 0 && len(s) > maxLen {
		s = s[:maxLen]
	}
	return s
}
