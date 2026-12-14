// Package oidc signs people in with any standard OpenID Connect provider using the authorization
// code flow with PKCE (S256), state and nonce.
//
// It returns an [Identity] and nothing more: creating users and sessions is the caller's job.
// Users must be keyed by (Issuer, Subject), never by email alone.
//
// The flow:
//
//	url, err := p.Begin(w, r)   // sets a short-lived signed state cookie
//	http.Redirect(w, r, url, http.StatusFound)
//	...
//	id, err := p.Callback(w, r) // on the redirect URL; checks state, exchanges the code, verifies the ID token
package oidc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// Errors a caller may want to tell apart. Other failures are wrapped, descriptive errors that
// never contain codes, tokens, secrets or cookie values.
var (
	// ErrInvalidState means the callback's state did not match a valid, unexpired state cookie
	// (missing, tampered, expired, replayed in another browser, or for another provider).
	ErrInvalidState = errors.New("oidc: invalid or expired sign-in state")
	// ErrLoginRequired means a silent (prompt=none) attempt needs the user to interact with the
	// provider; start a normal [Provider.Begin] instead.
	ErrLoginRequired = errors.New("oidc: provider requires interactive sign-in")
	// ErrAccessDenied means the user or the provider declined the sign-in.
	ErrAccessDenied = errors.New("oidc: sign-in was denied")
	// ErrEmailNotAllowed means allowed email domains are configured and the identity has no
	// verified email in one of them.
	ErrEmailNotAllowed = errors.New("oidc: email is not verified or not in an allowed domain")
)

const (
	defaultHTTPTimeout = 10 * time.Second
	stateTTL           = 10 * time.Minute
	clockSkew          = time.Minute
	jwksMinRefresh     = 10 * time.Second
	maxBodyBytes       = 1 << 20
	minCookieKeyLen    = 32
)

// Config is the settings for one OIDC provider.
type Config struct {
	Issuer       string // exact issuer URL, e.g. https://accounts.visioffice.app
	ClientID     string
	ClientSecret string // empty for a public client (token endpoint auth "none")
	RedirectURL  string // absolute callback URL registered with the provider
	// Scopes requested; default "openid email profile". "openid" is always included.
	Scopes []string
	// AllowedEmailDomains, when non-empty, admits only identities with a verified email whose
	// domain is exactly one of these (case-insensitive; subdomains are not included).
	AllowedEmailDomains []string
	// DisplayName is shown on the sign-in button; default is the issuer's host.
	DisplayName string
	// UseUserinfo calls the userinfo endpoint (when the provider has one) after the token
	// exchange and fills email, email_verified and name from it.
	UseUserinfo bool
	// CookieKey is the HMAC key for the state cookie, at least 32 random bytes.
	CookieKey []byte
	// HTTPClient is used for all calls to the provider. Default: a client with a 10 s timeout.
	HTTPClient *http.Client
}

// Identity is a signed-in person as asserted by the provider.
type Identity struct {
	Issuer        string
	Subject       string
	SessionID     string // optional sid from the verified ID token
	Email         string
	EmailVerified bool
	Name          string
}

// Provider runs the sign-in flow against one OIDC provider. It is safe for concurrent use.
// Discovery happens on first use (or [Provider.Discover]) and is retried until it succeeds.
type Provider struct {
	cfg       Config
	scopes    []string
	domains   []string
	cookieKey []byte
	client    *http.Client
	now       func() time.Time

	mu   sync.Mutex
	meta *metadata

	keys keyCache
}

// New checks cfg and returns a Provider. It does not contact the provider.
func New(cfg Config) (*Provider, error) {
	if err := checkURL(cfg.Issuer); err != nil {
		return nil, fmt.Errorf("oidc issuer: %w", err)
	}
	if cfg.ClientID == "" {
		return nil, errors.New("oidc: client id is required")
	}
	if err := checkURL(cfg.RedirectURL); err != nil {
		return nil, fmt.Errorf("oidc redirect url: %w", err)
	}
	if len(cfg.CookieKey) < minCookieKeyLen {
		return nil, fmt.Errorf("oidc: cookie key must be at least %d bytes", minCookieKeyLen)
	}
	scopes := cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "email", "profile"}
	}
	if !slices.Contains(scopes, "openid") {
		scopes = append([]string{"openid"}, scopes...)
	}
	var domains []string
	for _, d := range cfg.AllowedEmailDomains {
		d = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@"))
		if d != "" {
			domains = append(domains, d)
		}
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	if cfg.DisplayName == "" {
		u, _ := url.Parse(cfg.Issuer)
		cfg.DisplayName = u.Host
	}
	return &Provider{
		cfg:       cfg,
		scopes:    slices.Clone(scopes),
		domains:   domains,
		cookieKey: deriveCookieKey(cfg.CookieKey),
		client:    client,
		now:       time.Now,
	}, nil
}

// DisplayName is the name to show on the sign-in button.
func (p *Provider) DisplayName() string { return p.cfg.DisplayName }

// Issuer is the configured issuer URL.
func (p *Provider) Issuer() string { return p.cfg.Issuer }

// Discover fetches and checks the provider's metadata if it has not been fetched yet. Calling it
// at startup surfaces configuration errors early; it is optional.
func (p *Provider) Discover(ctx context.Context) error {
	_, err := p.metadata(ctx)
	return err
}

// Begin starts an interactive sign-in: it sets the state cookie on w and returns the provider URL
// to redirect the browser to.
func (p *Provider) Begin(w http.ResponseWriter, r *http.Request) (string, error) {
	return p.begin(w, r, false)
}

// BeginSilent starts a silent re-authentication (prompt=none). If the provider cannot sign the
// user in without interaction, [Provider.Callback] returns [ErrLoginRequired].
func (p *Provider) BeginSilent(w http.ResponseWriter, r *http.Request) (string, error) {
	return p.begin(w, r, true)
}

func (p *Provider) begin(w http.ResponseWriter, r *http.Request, silent bool) (string, error) {
	meta, err := p.metadata(r.Context())
	if err != nil {
		return "", err
	}
	st := flowState{
		Issuer:   p.cfg.Issuer,
		ClientID: p.cfg.ClientID,
		State:    randomToken(),
		Nonce:    randomToken(),
		Verifier: randomToken(),
		Expires:  p.now().Add(stateTTL).Unix(),
	}
	u, err := url.Parse(meta.AuthorizationEndpoint)
	if err != nil {
		return "", fmt.Errorf("oidc: parsing authorization endpoint: %w", err)
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", p.cfg.ClientID)
	q.Set("redirect_uri", p.cfg.RedirectURL)
	q.Set("scope", strings.Join(p.scopes, " "))
	q.Set("state", st.State)
	q.Set("nonce", st.Nonce)
	q.Set("code_challenge", pkceChallenge(st.Verifier))
	q.Set("code_challenge_method", "S256")
	if silent {
		q.Set("prompt", "none")
	}
	u.RawQuery = q.Encode()
	http.SetCookie(w, p.stateCookie(st))
	return u.String(), nil
}

// Callback completes the sign-in on the redirect URL. It checks state against the cookie set by
// Begin (and clears that cookie), exchanges the code, verifies the ID token and returns who
// signed in.
func (p *Provider) Callback(w http.ResponseWriter, r *http.Request) (*Identity, error) {
	ctx := r.Context()
	q := r.URL.Query()
	st, err := p.readState(r, q.Get("state"))
	if err != nil {
		return nil, err
	}
	http.SetCookie(w, clearCookie(st.State))

	meta, err := p.metadata(ctx)
	if err != nil {
		return nil, err
	}
	// RFC 9207: the authorization response names its issuer; it must be ours.
	if iss := q.Get("iss"); iss != "" || meta.AuthorizationResponseIss {
		if iss != p.cfg.Issuer {
			return nil, errors.New("oidc: authorization response issuer mismatch")
		}
	}
	if e := q.Get("error"); e != "" {
		switch e {
		case "login_required", "interaction_required", "consent_required", "account_selection_required":
			return nil, ErrLoginRequired
		case "access_denied":
			return nil, ErrAccessDenied
		}
		return nil, fmt.Errorf("oidc: provider returned error %q", safeCode(e))
	}
	code := q.Get("code")
	if code == "" {
		return nil, errors.New("oidc: callback has no code")
	}
	tok, err := p.exchange(ctx, meta, code, st.Verifier)
	if err != nil {
		return nil, err
	}
	claims, err := p.verifyIDToken(ctx, meta, tok.IDToken, st.Nonce, tok.AccessToken)
	if err != nil {
		return nil, err
	}
	id := &Identity{
		Issuer:        p.cfg.Issuer,
		Subject:       claims.Sub,
		SessionID:     claims.SID,
		Email:         claims.Email,
		EmailVerified: bool(claims.EmailVerified),
		Name:          claims.displayName(),
	}
	if p.cfg.UseUserinfo && meta.UserinfoEndpoint != "" && tok.AccessToken != "" {
		if err := p.userinfo(ctx, meta, tok.AccessToken, id); err != nil {
			return nil, err
		}
	}
	if err := p.checkEmail(id); err != nil {
		return nil, err
	}
	return id, nil
}

func (p *Provider) checkEmail(id *Identity) error {
	if len(p.domains) == 0 {
		return nil
	}
	if id.Email == "" || !id.EmailVerified {
		return ErrEmailNotAllowed
	}
	at := strings.LastIndexByte(id.Email, '@')
	if at < 0 || !slices.Contains(p.domains, strings.ToLower(id.Email[at+1:])) {
		return ErrEmailNotAllowed
	}
	return nil
}

// checkURL requires an absolute https URL, or http on a loopback host (local development).
func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || raw == "" {
		return errors.New("must be an absolute URL")
	}
	if u.Host == "" {
		return errors.New("must be an absolute URL")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopback(u.Hostname()) {
			return nil
		}
	}
	return errors.New("must use https (http only on localhost)")
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// safeCode keeps an OAuth error code printable and short; it is provider-controlled input.
func safeCode(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	return strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || r == '.' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, s)
}
