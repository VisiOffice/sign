package mail_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/mail"
)

type capturedSMTP struct {
	From     string
	To       []string
	Data     []byte
	UsedTLS  bool
	AuthUser string
	AuthPass string
	AuthTLS  bool
}

type fakeSMTPOptions struct {
	OfferSTARTTLS bool
	ImplicitTLS   bool
	RequireAuth   bool
	ExpectUser    string
	ExpectPass    string
	// DataResponses optionally scripts SMTP responses to the DATA terminator, one per attempt.
	// Empty entry or exhausted slice returns "250 OK".
	DataResponses []string
	// RcptResponses optionally scripts SMTP responses to RCPT TO, one per attempt.
	RcptResponses []string
}

type fakeSMTPServer struct {
	ln        net.Listener
	addr      string
	port      int
	tlsConfig *tls.Config
	clientTLS *tls.Config
	opts      fakeSMTPOptions

	mu          sync.Mutex
	attempts    int
	dataAttempt int
	rcptAttempt int
	received    []capturedSMTP
	wg          sync.WaitGroup
}

func startFakeSMTP(t *testing.T, opts fakeSMTPOptions) *fakeSMTPServer {
	t.Helper()
	serverTLS, clientTLS := generateTestTLS(t)

	var (
		ln  net.Listener
		err error
	)
	if opts.ImplicitTLS {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatalf("listening fake smtp: %v", err)
	}

	s := &fakeSMTPServer{
		ln:        ln,
		addr:      ln.Addr().String(),
		port:      ln.Addr().(*net.TCPAddr).Port,
		tlsConfig: serverTLS,
		clientTLS: clientTLS,
		opts:      opts,
	}
	s.wg.Add(1)
	go s.serve()
	t.Cleanup(func() {
		_ = ln.Close()
		s.wg.Wait()
	})
	return s
}

func (s *fakeSMTPServer) serve() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleConn(c)
		}(conn)
	}
}

func (s *fakeSMTPServer) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	s.mu.Lock()
	s.attempts++
	s.mu.Unlock()

	usedTLS := s.opts.ImplicitTLS
	tp := textproto.NewConn(conn)
	_ = tp.PrintfLine("220 fake.smtp.local ESMTP")

	var cur capturedSMTP
	cur.UsedTLS = usedTLS
	authed := false

	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "EHLO "), strings.HasPrefix(upper, "HELO "):
			exts := []string{"250-fake.smtp.local"}
			if s.opts.OfferSTARTTLS && !usedTLS {
				exts = append(exts, "250-STARTTLS")
			}
			if usedTLS || !s.opts.OfferSTARTTLS {
				exts = append(exts, "250-AUTH PLAIN")
			}
			exts = append(exts, "250 SIZE 10485760")
			for _, e := range exts {
				_ = tp.PrintfLine("%s", e)
			}

		case upper == "STARTTLS":
			if !s.opts.OfferSTARTTLS || usedTLS {
				_ = tp.PrintfLine("502 STARTTLS not available")
				continue
			}
			_ = tp.PrintfLine("220 Ready to start TLS")
			tlsConn := tls.Server(conn, s.tlsConfig)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			tp = textproto.NewConn(conn)
			usedTLS = true
			cur.UsedTLS = true

		case strings.HasPrefix(upper, "AUTH PLAIN"):
			payload := strings.TrimSpace(line[len("AUTH PLAIN"):])
			if payload == "" {
				_ = tp.PrintfLine("334 ")
				payload, err = tp.ReadLine()
				if err != nil {
					return
				}
			}
			raw, err := base64.StdEncoding.DecodeString(payload)
			if err != nil {
				_ = tp.PrintfLine("501 Invalid base64")
				continue
			}
			parts := bytes.Split(raw, []byte{0})
			if len(parts) != 3 {
				_ = tp.PrintfLine("535 Authentication credentials invalid")
				continue
			}
			cur.AuthUser = string(parts[1])
			cur.AuthPass = string(parts[2])
			cur.AuthTLS = usedTLS
			if s.opts.ExpectUser != "" && (cur.AuthUser != s.opts.ExpectUser || cur.AuthPass != s.opts.ExpectPass) {
				_ = tp.PrintfLine("535 Authentication credentials invalid")
				continue
			}
			authed = true
			_ = tp.PrintfLine("235 Authentication successful")

		case strings.HasPrefix(upper, "MAIL FROM:"):
			if s.opts.RequireAuth && !authed {
				_ = tp.PrintfLine("530 Authentication required")
				continue
			}
			cur.From = strings.Trim(strings.TrimSpace(line[len("MAIL FROM:"):]), "<>")
			_ = tp.PrintfLine("250 OK")

		case strings.HasPrefix(upper, "RCPT TO:"):
			addr := strings.Trim(strings.TrimSpace(line[len("RCPT TO:"):]), "<>")
			resp := s.nextRcptResponse()
			if resp != "" {
				_ = tp.PrintfLine("%s", resp)
				continue
			}
			cur.To = append(cur.To, addr)
			_ = tp.PrintfLine("250 OK")

		case upper == "DATA":
			_ = tp.PrintfLine("354 Start mail input; end with <CRLF>.<CRLF>")
			data, err := readDotBody(tp.R)
			if err != nil {
				return
			}
			resp := s.nextDataResponse()
			if resp != "" && !strings.HasPrefix(resp, "2") {
				_ = tp.PrintfLine("%s", resp)
				continue
			}
			cur.Data = data
			s.mu.Lock()
			s.received = append(s.received, cur)
			s.mu.Unlock()
			if resp != "" {
				_ = tp.PrintfLine("%s", resp)
			} else {
				_ = tp.PrintfLine("250 OK")
			}

		case upper == "RSET":
			cur = capturedSMTP{UsedTLS: usedTLS}
			_ = tp.PrintfLine("250 OK")

		case upper == "QUIT":
			_ = tp.PrintfLine("221 Bye")
			return

		default:
			_ = tp.PrintfLine("502 Command not implemented")
		}
	}
}

func readDotBody(r *bufio.Reader) ([]byte, error) {
	var buf bytes.Buffer
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "." {
			return buf.Bytes(), nil
		}
		if strings.HasPrefix(trimmed, "..") {
			trimmed = trimmed[1:]
		}
		buf.WriteString(trimmed)
		buf.WriteString("\r\n")
	}
}

func (s *fakeSMTPServer) nextRcptResponse() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rcptAttempt < len(s.opts.RcptResponses) {
		r := s.opts.RcptResponses[s.rcptAttempt]
		s.rcptAttempt++
		return r
	}
	return ""
}

func (s *fakeSMTPServer) nextDataResponse() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dataAttempt < len(s.opts.DataResponses) {
		r := s.opts.DataResponses[s.dataAttempt]
		s.dataAttempt++
		return r
	}
	return ""
}

func (s *fakeSMTPServer) Received() []capturedSMTP {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]capturedSMTP, len(s.received))
	copy(out, s.received)
	return out
}

func (s *fakeSMTPServer) Attempts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.attempts
}

// generateTestTLS creates an ephemeral self-signed ECDSA certificate at test time (never committed).
func generateTestTLS(t *testing.T) (serverCfg *tls.Config, clientCfg *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "smtp.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", "smtp.example.com"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	serverCfg = &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
	}
	clientCfg = &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
	}
	return serverCfg, clientCfg
}

func TestSMTPSTARTTLSAndAuthPlain(t *testing.T) {
	srv := startFakeSMTP(t, fakeSMTPOptions{
		OfferSTARTTLS: true,
		RequireAuth:   true,
		ExpectUser:    "ses-user",
		ExpectPass:    "ses-secret-password",
	})

	tr, err := mail.NewSMTP(mail.SMTPConfig{
		Host:       "127.0.0.1",
		Port:       srv.port,
		User:       "ses-user",
		Password:   config.Secret("ses-secret-password"),
		From:       mail.Address{Name: "VisiSign", Email: "noreply@sign.example.com"},
		Domain:     "sign.example.com",
		RequireTLS: true,
		TLSConfig:  srv.clientTLS,
	})
	if err != nil {
		t.Fatal(err)
	}

	msg := mail.Message{
		To:      mail.Address{Name: "Renée", Email: "renee@example.org"},
		Subject: "Bitte unterschreiben: Vertrag",
		Text:    "Plain body.",
		HTML:    "<p>HTML body.</p>",
	}
	if err := tr.Send(context.Background(), msg); err != nil {
		t.Fatalf("Send: %v", err)
	}

	got := srv.Received()
	if len(got) != 1 {
		t.Fatalf("received %d messages, want 1", len(got))
	}
	if !got[0].UsedTLS || !got[0].AuthTLS {
		t.Fatalf("expected TLS for session and auth: %+v", got[0])
	}
	if got[0].AuthUser != "ses-user" || got[0].AuthPass != "ses-secret-password" {
		t.Fatalf("unexpected auth credentials: %q", got[0].AuthUser)
	}
	if got[0].From != "noreply@sign.example.com" || len(got[0].To) != 1 || got[0].To[0] != "renee@example.org" {
		t.Fatalf("envelope mismatch: from=%q to=%v", got[0].From, got[0].To)
	}

	parsed := parseMIME(t, got[0].Data)
	if normalizeCRLF(parsed.Text) != "Plain body." {
		t.Fatalf("parsed text = %q", parsed.Text)
	}
}

func TestSMTPSTARTTLSRequired(t *testing.T) {
	// Fake server does NOT offer STARTTLS.
	noTLS := startFakeSMTP(t, fakeSMTPOptions{OfferSTARTTLS: false})

	// 1. Non-localhost host MUST refuse without STARTTLS (even with RequireTLS=false).
	remoteTr, err := mail.NewSMTP(mail.SMTPConfig{
		Host: "smtp.example.com",
		Port: 587,
		From: mail.Address{Email: "noreply@example.com"},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, noTLS.addr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = remoteTr.Send(context.Background(), mail.Message{
		To:      mail.Address{Email: "ada@example.com"},
		Subject: "Test",
		Text:    "Hi",
		HTML:    "<p>Hi</p>",
	})
	if !errors.Is(err, mail.ErrSTARTTLSRequired) {
		t.Fatalf("remote host without STARTTLS: got err = %v, want ErrSTARTTLSRequired", err)
	}

	// 2. Localhost with RequireTLS=true MUST refuse without STARTTLS.
	strictLocal, err := mail.NewSMTP(mail.SMTPConfig{
		Host:       "127.0.0.1",
		Port:       noTLS.port,
		From:       mail.Address{Email: "noreply@example.com"},
		RequireTLS: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = strictLocal.Send(context.Background(), mail.Message{
		To:      mail.Address{Email: "ada@example.com"},
		Subject: "Test",
		Text:    "Hi",
		HTML:    "<p>Hi</p>",
	})
	if !errors.Is(err, mail.ErrSTARTTLSRequired) {
		t.Fatalf("strict localhost without STARTTLS: got err = %v, want ErrSTARTTLSRequired", err)
	}

	// 3. Localhost with AUTH PLAIN MUST refuse without TLS!
	authLocal, err := mail.NewSMTP(mail.SMTPConfig{
		Host:     "127.0.0.1",
		Port:     noTLS.port,
		User:     "user",
		Password: config.Secret("top-secret-pw"),
		From:     mail.Address{Email: "noreply@example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = authLocal.Send(context.Background(), mail.Message{
		To:      mail.Address{Email: "ada@example.com"},
		Subject: "Test",
		Text:    "Hi",
		HTML:    "<p>Hi</p>",
	})
	if !errors.Is(err, mail.ErrAuthRequiresTLS) {
		t.Fatalf("localhost AUTH without TLS: got err = %v, want ErrAuthRequiresTLS", err)
	}
	if strings.Contains(err.Error(), "top-secret-pw") {
		t.Fatalf("error leaked password: %v", err)
	}

	// 4. Localhost WITHOUT auth and WITHOUT STARTTLS succeeds (local dev relay).
	plainLocal, err := mail.NewSMTP(mail.SMTPConfig{
		Host: "127.0.0.1",
		Port: noTLS.port,
		From: mail.Address{Email: "noreply@example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := plainLocal.Send(context.Background(), mail.Message{
		To:      mail.Address{Email: "ada@example.com"},
		Subject: "Local Dev",
		Text:    "Hi",
		HTML:    "<p>Hi</p>",
	}); err != nil {
		t.Fatalf("localhost without auth/STARTTLS failed: %v", err)
	}
	if len(noTLS.Received()) != 1 {
		t.Fatalf("expected 1 delivered message on local dev relay, got %d", len(noTLS.Received()))
	}

	// 5. Same non-localhost host succeeds once the server offers STARTTLS.
	withTLS := startFakeSMTP(t, fakeSMTPOptions{OfferSTARTTLS: true})
	remoteOK, err := mail.NewSMTP(mail.SMTPConfig{
		Host:      "smtp.example.com",
		Port:      587,
		From:      mail.Address{Email: "noreply@example.com"},
		TLSConfig: withTLS.clientTLS,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, withTLS.addr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := remoteOK.Send(context.Background(), mail.Message{
		To:      mail.Address{Email: "ada@example.com"},
		Subject: "Remote TLS OK",
		Text:    "Hi",
		HTML:    "<p>Hi</p>",
	}); err != nil {
		t.Fatalf("remote host with STARTTLS failed: %v", err)
	}
	if got := withTLS.Received(); len(got) != 1 || !got[0].UsedTLS {
		t.Fatalf("expected 1 TLS delivery, got %+v", got)
	}
}

func TestSMTPImplicitTLS(t *testing.T) {
	srv := startFakeSMTP(t, fakeSMTPOptions{
		ImplicitTLS: true,
		RequireAuth: true,
		ExpectUser:  "AKIA_SES_USER",
		ExpectPass:  "ses-password-465",
	})

	// Simulate port 465 via DialContext so port==465 automatic implicit TLS is also exercised.
	tr, err := mail.NewSMTP(mail.SMTPConfig{
		Host:      "smtp.example.com",
		Port:      465,
		User:      "AKIA_SES_USER",
		Password:  config.Secret("ses-password-465"),
		From:      mail.Address{Name: "VisiSign", Email: "noreply@example.com"},
		TLSConfig: srv.clientTLS,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.addr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.Send(context.Background(), mail.Message{
		To:      mail.Address{Email: "ada@example.com"},
		Subject: "Port 465 Implicit TLS",
		Text:    "Hello over 465",
		HTML:    "<p>Hello over 465</p>",
	}); err != nil {
		t.Fatalf("Send over implicit TLS: %v", err)
	}

	got := srv.Received()
	if len(got) != 1 || !got[0].UsedTLS || !got[0].AuthTLS {
		t.Fatalf("expected 1 implicit TLS authenticated delivery, got %+v", got)
	}
}

func TestSMTPErrorClassificationAndSecretRedaction(t *testing.T) {
	srv := startFakeSMTP(t, fakeSMTPOptions{
		OfferSTARTTLS: true,
		RequireAuth:   true,
		ExpectUser:    "good",
		ExpectPass:    "goodpass",
	})

	secret := "MY_ULTRA_SECRET_SMTP_PASS"
	tr, err := mail.NewSMTP(mail.SMTPConfig{
		Host:      "127.0.0.1",
		Port:      srv.port,
		User:      "bad",
		Password:  config.Secret(secret),
		From:      mail.Address{Email: "noreply@example.com"},
		TLSConfig: srv.clientTLS,
	})
	if err != nil {
		t.Fatal(err)
	}

	err = tr.Send(context.Background(), mail.Message{
		To:      mail.Address{Email: "ada@example.com"},
		Subject: "Auth fail",
		Text:    "Body",
	})
	var smtpErr *mail.SMTPError
	if !errors.As(err, &smtpErr) || !smtpErr.Permanent() || smtpErr.Code != 535 {
		t.Fatalf("got err = %v, want permanent SMTPError 535", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("auth error leaked password: %v", err)
	}

	// Verify config.Mail helper.
	cfg, err := mail.SMTPConfigFrom(config.Mail{
		From:         "VisiSign <noreply@example.com>",
		SMTPHost:     "127.0.0.1",
		SMTPPort:     587,
		SMTPUser:     "u",
		SMTPPassword: config.Secret("p"),
	})
	if err != nil {
		t.Fatalf("SMTPConfigFrom: %v", err)
	}
	if cfg.From.Name != "VisiSign" || cfg.From.Email != "noreply@example.com" || fmt.Sprint(cfg.Password) == "p" {
		t.Fatalf("unexpected SMTPConfigFrom result: %+v", cfg)
	}
}
