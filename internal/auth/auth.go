package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/VisiOffice/sign/internal/auth/oidc"
	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/store"
)

// BuiltinIssuer is the issuer of built-in accounts. Their subject is the user id.
const BuiltinIssuer = "visisign"

// Lifetimes of the one-time tokens.
const (
	setupTTL     = 24 * time.Hour
	emailLinkTTL = 15 * time.Minute
	cliLinkTTL   = 24 * time.Hour // links printed by `visisign user`, relayed by the operator
	inviteTTL    = 7 * 24 * time.Hour
	challengeTTL = 5 * time.Minute
	touchEvery   = time.Minute // last_seen_at is written at most this often
)

// LinkMailer sends emailed sign-in links. url carries a one-time token: implementations must
// not log it.
type LinkMailer interface {
	SendSignInLink(ctx context.Context, toEmail, url string) error
}

// InviteMailer is optionally implemented by a LinkMailer to send invitations with their own
// wording. Without it, invitations go out through SendSignInLink.
type InviteMailer interface {
	SendInvite(ctx context.Context, toEmail, orgName, url string) error
}

// Options are the parts of Auth that do not come from settings.
type Options struct {
	// Mailer sends emailed sign-in links and invitations. Nil turns emailed links off.
	Mailer LinkMailer
	// Logger defaults to slog.Default().
	Logger *slog.Logger
	// Now is the clock; default time.Now. Tests inject one.
	Now func() time.Time
	// OIDCHTTPClient is used for calls to the OIDC provider (default: 10 s timeout).
	OIDCHTTPClient *http.Client
}

// Auth signs people in and keeps their sessions. Create it with New.
type Auth struct {
	db     *store.DB
	log    *slog.Logger
	mailer LinkMailer
	clock  func() time.Time

	baseURL  string // without trailing slash
	origin   string // scheme://host[:port]
	secure   bool   // https: Secure cookies with the __Host- prefix
	idle     time.Duration
	absolute time.Duration

	builtin  bool
	wa       *webauthn.WebAuthn // nil when built-in accounts are off
	oidc     *oidc.Provider     // nil when no provider is configured
	oidcOpen bool               // auth.oidc.new_users = "open"

	emailLimit *limiter
	ipLimit    *limiter

	pending sync.WaitGroup // background mail sends

	purgeMu   sync.Mutex
	lastPurge time.Time
}

// New builds Auth from settings. It reads (and on first use creates) the server's own random
// keys in the database, so db must be migrated. It does not contact the OIDC provider.
func New(ctx context.Context, cfg *config.Config, db *store.DB, opts Options) (*Auth, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("auth: base_url must be an absolute http(s) URL")
	}
	if u.Path != "" && u.Path != "/" {
		return nil, errors.New("auth: base_url must not have a path (cookies are scoped to /)")
	}
	local := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"
	if u.Scheme == "http" && !local {
		return nil, errors.New("auth: base_url must be https (http only for localhost or 127.0.0.1)")
	}
	a := &Auth{
		db:         db,
		log:        opts.Logger,
		mailer:     opts.Mailer,
		baseURL:    u.Scheme + "://" + u.Host,
		origin:     u.Scheme + "://" + u.Host,
		secure:     u.Scheme == "https",
		idle:       cfg.Session.Idle,
		absolute:   cfg.Session.Absolute,
		builtin:    cfg.Auth.Builtin,
		oidcOpen:   cfg.Auth.OIDC.NewUsers == "open",
		emailLimit: newLimiter(3, 15*time.Minute),
		ipLimit:    newLimiter(30, 15*time.Minute),
	}
	if a.log == nil {
		a.log = slog.Default()
	}
	a.clock = time.Now
	if opts.Now != nil {
		a.clock = opts.Now
	}
	if a.idle <= 0 {
		a.idle = 7 * 24 * time.Hour
	}
	if a.absolute < a.idle {
		a.absolute = a.idle
	}

	if a.builtin && net.ParseIP(u.Hostname()) != nil {
		// WebAuthn relying party ids are domain names; browsers refuse IP addresses.
		a.log.WarnContext(ctx, "passkeys are off: base_url uses an IP address; use a host name (e.g. http://localhost)")
	} else if a.builtin {
		a.wa, err = webauthn.New(&webauthn.Config{
			RPID:          u.Hostname(),
			RPDisplayName: "VisiSign",
			RPOrigins:     []string{a.origin},
			AuthenticatorSelection: protocol.AuthenticatorSelection{
				ResidentKey:        protocol.ResidentKeyRequirementRequired,
				RequireResidentKey: protocol.ResidentKeyRequired(),
				UserVerification:   protocol.VerificationRequired,
			},
			AttestationPreference: protocol.PreferNoAttestation,
		})
		if err != nil {
			return nil, fmt.Errorf("auth: setting up passkeys: %w", err)
		}
	}

	if o := cfg.Auth.OIDC; o.Enabled() {
		key, err := a.serverKey(ctx, "oidc_state_cookie")
		if err != nil {
			return nil, err
		}
		a.oidc, err = oidc.New(oidc.Config{
			Issuer:              o.Issuer,
			ClientID:            o.ClientID,
			ClientSecret:        o.ClientSecret.Reveal(),
			RedirectURL:         a.baseURL + "/auth/oidc/callback",
			AllowedEmailDomains: o.AllowedDomains,
			DisplayName:         o.Name,
			CookieKey:           key,
			HTTPClient:          opts.OIDCHTTPClient,
		})
		if err != nil {
			return nil, fmt.Errorf("auth: %w", err)
		}
	}
	return a, nil
}

// Close waits for emails still being sent in the background.
func (a *Auth) Close() { a.pending.Wait() }

// now is the clock in UTC at database precision.
func (a *Auth) now() time.Time { return a.clock().UTC().Truncate(time.Microsecond) }

// serverKey returns a 32-byte random key stored in auth_keys under name, creating it once.
func (a *Auth) serverKey(ctx context.Context, name string) ([]byte, error) {
	if _, err := a.db.ExecContext(ctx,
		"INSERT INTO auth_keys (name, value, created_at) VALUES (?, ?, ?) ON CONFLICT (name) DO NOTHING",
		name, randomBytes(32), a.now()); err != nil {
		return nil, fmt.Errorf("auth: storing %s key: %w", name, err)
	}
	var key []byte
	if err := a.db.QueryRowContext(ctx, "SELECT value FROM auth_keys WHERE name = ?", name).Scan(&key); err != nil {
		return nil, fmt.Errorf("auth: reading %s key: %w", name, err)
	}
	if len(key) < 32 {
		return nil, fmt.Errorf("auth: %s key is too short", name)
	}
	return key, nil
}

// Routes registers every sign-in, session and invite route on mux.
//
// Aliases: the paths in the work order and the ones the web client (web/src/api) calls are
// both served where they differ.
func (a *Auth) Routes(mux *http.ServeMux) {
	h := func(pattern string, fn http.HandlerFunc) { mux.Handle(pattern, a.csrf(fn)) }
	authed := func(pattern string, fn func(http.ResponseWriter, *http.Request, *principal)) {
		mux.Handle(pattern, a.csrf(a.withPrincipal(true, fn)))
	}

	h("GET /api/auth/options", a.handleOptions)
	mux.Handle("GET /api/me", a.csrf(a.withPrincipal(false, a.handleMe)))
	mux.Handle("GET /api/auth/me", a.csrf(a.withPrincipal(false, a.handleMe)))
	h("POST /api/auth/signout", a.handleSignOut)
	h("POST /api/auth/logout", a.handleSignOut)

	h("POST /api/setup", a.handleSetup)
	h("POST /api/auth/setup", a.handleSetup)

	mux.Handle("POST /api/auth/passkey/register/begin", a.csrf(a.withPrincipal(false, a.handlePasskeyRegisterBegin)))
	mux.Handle("POST /api/auth/passkey/register/finish", a.csrf(a.withPrincipal(false, a.handlePasskeyRegisterFinish)))
	h("POST /api/auth/passkey/login/begin", a.handlePasskeyLoginBegin)
	h("POST /api/auth/passkey/login/finish", a.handlePasskeyLoginFinish)

	h("POST /api/auth/email-link", a.handleEmailLink)
	h("GET /auth/link", a.handleLink)

	h("GET /auth/oidc/start", a.handleOIDCStart)
	h("GET /api/auth/oidc/{provider}/start", a.handleOIDCStart)
	h("GET /auth/oidc/callback", a.handleOIDCCallback)
	// The provider authenticates this POST with a signed token, independently of browser cookies.
	mux.HandleFunc("POST "+backchannelLogoutPath, a.handleBackchannelLogout)

	authed("POST /api/settings/members/invite", a.handleInviteCreate)
	authed("GET /api/settings/invites", a.handleInviteList)
	authed("DELETE /api/settings/invites/{id}", a.handleInviteRevoke)
	h("GET /auth/invite", a.handleInviteAccept)
}

// newToken returns a 256-bit random token (base64url, 43 characters) and its hex SHA-256.
func newToken() (token, hash string) {
	token = base64.RawURLEncoding.EncodeToString(randomBytes(32))
	return token, hashToken(token)
}

// hashToken is the stored form of a token: hex SHA-256.
func hashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand.Read never fails (Go 1.24+)
	return b
}

// validToken reports whether s looks like one of our tokens, before any database work.
func validToken(s string) bool {
	if len(s) != 43 {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil
}

// normEmail trims and lower-cases an email address and checks its rough shape.
func normEmail(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	at := strings.LastIndexByte(s, '@')
	if len(s) > 254 || at < 1 || at == len(s)-1 || strings.ContainsAny(s, " \t\r\n<>,;\"") {
		return "", false
	}
	return s, true
}

// clientIP is the connection's address. Behind a reverse proxy it is the proxy's: forwarded
// headers are not trusted because nothing says which proxies are ours.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// internalError logs err (which never contains a token) and answers a generic 500.
func (a *Auth) internalError(w http.ResponseWriter, r *http.Request, what string, err error) {
	a.log.ErrorContext(r.Context(), "auth: "+what, "err", err, "path", r.URL.Path)
	httpx.Error(w, http.StatusInternalServerError, "internal", "something went wrong")
}

// noReferrer marks a response whose request URL carried a token.
func noReferrer(w http.ResponseWriter) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
}
