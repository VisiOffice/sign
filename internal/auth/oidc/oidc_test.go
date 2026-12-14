package oidc

import (
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const redirectURL = "https://app.example/auth/oidc/callback"

func setup(t *testing.T, edit func(*Config)) (*Provider, *fakeProvider, *clock) {
	t.Helper()
	clk := &clock{t: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)}
	f := newFakeProvider(t, clk)
	cfg := Config{
		Issuer:       f.issuer(),
		ClientID:     f.client,
		ClientSecret: f.secret,
		RedirectURL:  redirectURL,
		CookieKey:    []byte("0123456789abcdef0123456789abcdef"),
		HTTPClient:   f.srv.Client(),
	}
	if edit != nil {
		edit(&cfg)
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p.now = clk.Now
	return p, f, clk
}

// flow is one sign-in in progress: what the browser holds after Begin and the provider redirect.
type flow struct {
	authURL string
	state   string
	code    string
	cookies []*http.Cookie
}

func start(t *testing.T, p *Provider, f *fakeProvider, silent bool) *flow {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "https://app.example/auth/oidc/start", nil)
	begin := p.Begin
	if silent {
		begin = p.BeginSilent
	}
	u, err := begin(rec, req)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	state, code := f.authorize(u)
	return &flow{authURL: u, state: state, code: code, cookies: rec.Result().Cookies()}
}

func (fl *flow) query() url.Values {
	return url.Values{"state": {fl.state}, "code": {fl.code}}
}

func finish(p *Provider, fl *flow, q url.Values) (*Identity, *httptest.ResponseRecorder, error) {
	req := httptest.NewRequest("GET", redirectURL+"?"+q.Encode(), nil)
	for _, c := range fl.cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	id, err := p.Callback(rec, req)
	return id, rec, err
}

func signIn(t *testing.T, p *Provider, f *fakeProvider) (*Identity, error) {
	t.Helper()
	fl := start(t, p, f, false)
	id, _, err := finish(p, fl, fl.query())
	return id, err
}

func TestHappyPath(t *testing.T) {
	for _, alg := range []string{"RS256", "ES256"} {
		t.Run(alg, func(t *testing.T) {
			p, f, _ := setup(t, nil)
			if alg == "ES256" {
				k := newECKey(t, "ec-1")
				f.set(func(f *fakeProvider) { f.published, f.signer = []fakeKey{k}, k })
			}
			fl := start(t, p, f, false)
			id, rec, err := finish(p, fl, fl.query())
			if err != nil {
				t.Fatalf("Callback: %v", err)
			}
			want := Identity{Issuer: f.issuer(), Subject: "user-123", Email: "ann@example.com", EmailVerified: true, Name: "Ann Example"}
			if *id != want {
				t.Fatalf("identity = %+v, want %+v", *id, want)
			}
			if f.authUsed != "basic" {
				t.Errorf("token endpoint auth = %q, want basic", f.authUsed)
			}
			// The state cookie is cleared on callback.
			cleared := false
			for _, c := range rec.Result().Cookies() {
				if c.Name == fl.cookies[0].Name && c.MaxAge < 0 {
					cleared = true
				}
			}
			if !cleared {
				t.Error("state cookie not cleared")
			}
		})
	}
}

func TestBeginRequestAndCookie(t *testing.T) {
	p, f, _ := setup(t, func(c *Config) { c.Scopes = []string{"email"} })
	fl := start(t, p, f, false)
	q := mustQuery(t, fl.authURL)
	if got := q.Get("scope"); got != "openid email" {
		t.Errorf("scope = %q, want openid always included", got)
	}
	if q.Get("redirect_uri") != redirectURL || q.Get("prompt") != "" {
		t.Errorf("redirect_uri/prompt = %q/%q", q.Get("redirect_uri"), q.Get("prompt"))
	}
	if q.Get("state") == q.Get("nonce") || len(q.Get("state")) < 43 || len(q.Get("code_challenge")) != 43 {
		t.Error("state, nonce or challenge malformed")
	}
	if len(fl.cookies) != 1 {
		t.Fatalf("got %d cookies, want 1", len(fl.cookies))
	}
	c := fl.cookies[0]
	if !strings.HasPrefix(c.Name, "__Host-") || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode ||
		c.Path != "/" || c.Domain != "" || c.MaxAge <= 0 || c.MaxAge > 600 {
		t.Errorf("cookie attributes wrong: %+v", c)
	}
	for _, secret := range []string{f.secret} {
		if strings.Contains(fl.authURL, secret) || strings.Contains(c.Value, secret) {
			t.Error("client secret leaked into URL or cookie")
		}
	}
}

func TestDefaultScopes(t *testing.T) {
	p, f, _ := setup(t, nil)
	fl := start(t, p, f, false)
	if got := mustQuery(t, fl.authURL).Get("scope"); got != "openid email profile" {
		t.Errorf("scope = %q", got)
	}
}

func TestClientSecretPost(t *testing.T) {
	p, f, _ := setup(t, nil)
	f.set(func(f *fakeProvider) { f.authMethods = []string{"private_key_jwt", "client_secret_post"} })
	if _, err := signIn(t, p, f); err != nil {
		t.Fatal(err)
	}
	if f.authUsed != "post" {
		t.Errorf("auth = %q, want post", f.authUsed)
	}
}

func TestUnsupportedClientAuth(t *testing.T) {
	p, f, _ := setup(t, nil)
	f.set(func(f *fakeProvider) { f.authMethods = []string{"private_key_jwt"} })
	if err := p.Discover(t.Context()); err == nil {
		t.Fatal("want error when provider supports neither basic nor post")
	}
}

func TestDiscoveryIssuerMismatch(t *testing.T) {
	p, f, _ := setup(t, nil)
	f.set(func(f *fakeProvider) { f.discoveryIssuer = "https://evil.example" })
	if err := p.Discover(t.Context()); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("err = %v, want issuer mismatch", err)
	}
	// Failure is not cached: once the document is right, discovery succeeds.
	f.set(func(f *fakeProvider) { f.discoveryIssuer = "" })
	if err := p.Discover(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestStateChecks(t *testing.T) {
	p, f, clk := setup(t, nil)
	other, _, _ := setup(t, func(c *Config) { c.ClientID = "another-client" })
	tests := []struct {
		name string
		edit func(fl *flow, q url.Values)
	}{
		{"wrong state", func(fl *flow, q url.Values) { q.Set("state", randomToken()) }},
		{"missing state", func(fl *flow, q url.Values) { q.Del("state") }},
		{"no cookie (other browser)", func(fl *flow, q url.Values) { fl.cookies = nil }},
		{"tampered cookie", func(fl *flow, q url.Values) {
			c := *fl.cookies[0]
			enc, sig, _ := strings.Cut(c.Value, ".")
			raw, _ := base64.RawURLEncoding.DecodeString(enc)
			var st map[string]any
			_ = json.Unmarshal(raw, &st)
			st["n"] = "attacker-nonce"
			raw, _ = json.Marshal(st)
			c.Value = base64.RawURLEncoding.EncodeToString(raw) + "." + sig
			fl.cookies = []*http.Cookie{&c}
		}},
		{"cookie signed with another key", func(fl *flow, q url.Values) {
			c := *fl.cookies[0]
			enc, _, _ := strings.Cut(c.Value, ".")
			m := hmac.New(sha256.New, deriveCookieKey([]byte("a-completely-different-32-byte-key!")))
			m.Write([]byte(enc))
			c.Value = enc + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
			fl.cookies = []*http.Cookie{&c}
		}},
		{"expired", func(fl *flow, q url.Values) { clk.Advance(11 * time.Minute) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fl := start(t, p, f, false)
			q := fl.query()
			tt.edit(fl, q)
			_, _, err := finish(p, fl, q)
			if !errors.Is(err, ErrInvalidState) {
				t.Fatalf("err = %v, want ErrInvalidState", err)
			}
		})
	}
	t.Run("cookie for another client", func(t *testing.T) {
		fl := start(t, p, f, false)
		_, _, err := finish(other, fl, fl.query())
		if !errors.Is(err, ErrInvalidState) {
			t.Fatalf("err = %v, want ErrInvalidState", err)
		}
	})
}

func TestIDTokenClaims(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(c map[string]any)
		ok     bool
	}{
		{"bad nonce", func(c map[string]any) { c["nonce"] = "not-the-nonce" }, false},
		{"missing nonce", func(c map[string]any) { delete(c, "nonce") }, false},
		{"wrong aud", func(c map[string]any) { c["aud"] = "someone-else" }, false},
		{"aud array with us and azp us", func(c map[string]any) { c["aud"] = []string{"visisign-test", "api"}; c["azp"] = "visisign-test" }, true},
		{"aud array without azp", func(c map[string]any) { c["aud"] = []string{"visisign-test", "api"} }, false},
		{"azp another client", func(c map[string]any) { c["azp"] = "someone-else" }, false},
		{"wrong iss", func(c map[string]any) { c["iss"] = "https://evil.example" }, false},
		{"missing sub", func(c map[string]any) { delete(c, "sub") }, false},
		{"expired", func(c map[string]any) { c["exp"] = c["iat"].(int64) - 120 }, false},
		{"expired within skew", func(c map[string]any) { c["exp"] = c["iat"].(int64) - 30 }, true},
		{"missing exp", func(c map[string]any) { delete(c, "exp") }, false},
		{"iat in future", func(c map[string]any) { c["iat"] = c["iat"].(int64) + 300 }, false},
		{"missing iat", func(c map[string]any) { delete(c, "iat") }, false},
		{"nbf in future", func(c map[string]any) { c["nbf"] = c["iat"].(int64) + 300 }, false},
		{"at_hash mismatch", func(c map[string]any) { c["at_hash"] = "AAAAAAAAAAAAAAAAAAAAAA" }, false},
		{"no at_hash", func(c map[string]any) { delete(c, "at_hash") }, true},
		{"email_verified as string", func(c map[string]any) { c["email_verified"] = "true" }, true},
		{"name from given/family", func(c map[string]any) { delete(c, "name"); c["given_name"] = "Ann"; c["family_name"] = "Example" }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, f, _ := setup(t, nil)
			f.set(func(f *fakeProvider) { f.mutate = tt.mutate })
			id, err := signIn(t, p, f)
			if tt.ok {
				if err != nil {
					t.Fatalf("want success, got %v", err)
				}
				if id.Name != "Ann Example" || !id.EmailVerified {
					t.Errorf("identity = %+v", id)
				}
				return
			}
			if err == nil {
				t.Fatal("want error, got success")
			}
			t.Logf("rejected: %v", err)
		})
	}
}

func TestKeyRotation(t *testing.T) {
	p, f, clk := setup(t, nil)
	if _, err := signIn(t, p, f); err != nil {
		t.Fatal(err)
	}
	// The provider rotates to a new key the client has not seen.
	k2 := newRSAKey(t, "rsa-2")
	f.set(func(f *fakeProvider) { f.published, f.signer = []fakeKey{k2}, k2 })

	// Within the minimum refresh interval, an unknown kid does not trigger a refetch.
	if _, err := signIn(t, p, f); err == nil {
		t.Fatal("want error for unknown kid inside refresh interval")
	}
	if f.jwksFetches != 1 {
		t.Fatalf("jwks fetches = %d, want 1", f.jwksFetches)
	}
	clk.Advance(jwksMinRefresh + time.Second)
	if _, err := signIn(t, p, f); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
	if f.jwksFetches != 2 {
		t.Fatalf("jwks fetches = %d, want 2", f.jwksFetches)
	}
	// Known key: no further fetches.
	if _, err := signIn(t, p, f); err != nil || f.jwksFetches != 2 {
		t.Fatalf("err = %v, fetches = %d", err, f.jwksFetches)
	}
}

func TestUnknownKidNeverPublished(t *testing.T) {
	p, f, _ := setup(t, nil)
	rogue := newRSAKey(t, "rogue")
	f.set(func(f *fakeProvider) { f.signer = rogue })
	if _, err := signIn(t, p, f); err == nil {
		t.Fatal("want error for token signed by an unpublished key")
	}
}

func TestPublishedKidWrongKey(t *testing.T) {
	p, f, _ := setup(t, nil)
	rogue := newRSAKey(t, "rsa-1") // same kid as the published key, different key
	f.set(func(f *fakeProvider) { f.signer = rogue })
	_, err := signIn(t, p, f)
	if err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("err = %v, want signature failure", err)
	}
}

func TestAlgorithmConfusion(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString
	tests := []struct {
		name string
		tok  func(f *fakeProvider, claims map[string]any) string
	}{
		{"alg none", func(f *fakeProvider, claims map[string]any) string {
			hdr, _ := json.Marshal(map[string]string{"alg": "none", "typ": "JWT"})
			body, _ := json.Marshal(claims)
			return b64(hdr) + "." + b64(body) + "."
		}},
		{"HS256 with the RSA public key as secret", func(f *fakeProvider, claims map[string]any) string {
			pub := &f.signer.priv.(*rsa.PrivateKey).PublicKey
			secret, _ := x509.MarshalPKIXPublicKey(pub)
			hdr, _ := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT", "kid": f.signer.kid})
			body, _ := json.Marshal(claims)
			signing := b64(hdr) + "." + b64(body)
			m := hmac.New(sha256.New, secret)
			m.Write([]byte(signing))
			return signing + "." + b64(m.Sum(nil))
		}},
		{"RS256 header on ES256 key", func(f *fakeProvider, claims map[string]any) string {
			ec := newECKey(t, f.signer.kid)
			tok := f.sign(ec, claims)
			parts := strings.Split(tok, ".")
			hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": f.signer.kid})
			return b64(hdr) + "." + parts[1] + "." + parts[2]
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, f, _ := setup(t, nil)
			f.set(func(f *fakeProvider) {
				f.rawToken = func(c map[string]any) string { return tt.tok(f, c) }
			})
			_, err := signIn(t, p, f)
			if err == nil {
				t.Fatal("want rejection")
			}
			t.Logf("rejected: %v", err)
		})
	}
}

func TestAllowedDomains(t *testing.T) {
	tests := []struct {
		name    string
		domains []string
		mutate  func(c map[string]any)
		wantErr error
	}{
		{"unverified email", []string{"example.com"}, func(c map[string]any) { c["email_verified"] = false }, ErrEmailNotAllowed},
		{"unverified string", []string{"example.com"}, func(c map[string]any) { c["email_verified"] = "false" }, ErrEmailNotAllowed},
		{"email_verified missing", []string{"example.com"}, func(c map[string]any) { delete(c, "email_verified") }, ErrEmailNotAllowed},
		{"no email", []string{"example.com"}, func(c map[string]any) { delete(c, "email") }, ErrEmailNotAllowed},
		{"other domain", []string{"example.org"}, nil, ErrEmailNotAllowed},
		{"subdomain is not the domain", []string{"example.com"}, func(c map[string]any) { c["email"] = "ann@evil.example.com" }, ErrEmailNotAllowed},
		{"domain suffix trick", []string{"example.com"}, func(c map[string]any) { c["email"] = "ann@evilexample.com" }, ErrEmailNotAllowed},
		{"allowed, case-insensitive", []string{"@EXAMPLE.com"}, func(c map[string]any) { c["email"] = "Ann@Example.COM" }, nil},
		{"unverified without allow-list is returned", nil, func(c map[string]any) { c["email_verified"] = false }, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, f, _ := setup(t, func(c *Config) { c.AllowedEmailDomains = tt.domains })
			f.set(func(f *fakeProvider) { f.mutate = tt.mutate })
			id, err := signIn(t, p, f)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if err == nil && tt.domains == nil && id.EmailVerified {
				t.Error("EmailVerified should be false")
			}
		})
	}
}

func TestUserinfo(t *testing.T) {
	p, f, _ := setup(t, func(c *Config) { c.UseUserinfo = true; c.AllowedEmailDomains = []string{"example.org"} })
	f.set(func(f *fakeProvider) {
		f.mutate = func(c map[string]any) { delete(c, "email"); delete(c, "email_verified"); delete(c, "name") }
		f.userinfo = map[string]any{"sub": "user-123", "email": "ann@example.org", "email_verified": true, "name": "Ann U"}
	})
	id, err := signIn(t, p, f)
	if err != nil {
		t.Fatal(err)
	}
	if id.Email != "ann@example.org" || !id.EmailVerified || id.Name != "Ann U" || id.Subject != "user-123" {
		t.Fatalf("identity = %+v", id)
	}

	f.set(func(f *fakeProvider) { f.userinfo["sub"] = "someone-else" })
	if _, err := signIn(t, p, f); err == nil || !strings.Contains(err.Error(), "subject") {
		t.Fatalf("err = %v, want subject mismatch", err)
	}
}

func TestSilent(t *testing.T) {
	p, f, _ := setup(t, nil)
	fl := start(t, p, f, true)
	if mustQuery(t, fl.authURL).Get("prompt") != "none" {
		t.Fatal("silent begin must send prompt=none")
	}
	for e, want := range map[string]error{
		"login_required":       ErrLoginRequired,
		"interaction_required": ErrLoginRequired,
		"consent_required":     ErrLoginRequired,
		"access_denied":        ErrAccessDenied,
	} {
		fl := start(t, p, f, true)
		_, _, err := finish(p, fl, url.Values{"state": {fl.state}, "error": {e}})
		if !errors.Is(err, want) {
			t.Errorf("%s: err = %v, want %v", e, err, want)
		}
	}
	// A provider error with a forged state is a state error, not a login error.
	fl = start(t, p, f, true)
	_, _, err := finish(p, fl, url.Values{"state": {randomToken()}, "error": {"login_required"}})
	if !errors.Is(err, ErrInvalidState) {
		t.Errorf("forged state: err = %v", err)
	}
	// Silent success works like a normal callback.
	fl = start(t, p, f, true)
	if _, _, err := finish(p, fl, fl.query()); err != nil {
		t.Fatal(err)
	}
}

func TestAuthorizationResponseIssuer(t *testing.T) {
	p, f, _ := setup(t, nil)
	f.set(func(f *fakeProvider) { f.respIss = true })

	fl := start(t, p, f, false)
	if _, _, err := finish(p, fl, fl.query()); err == nil {
		t.Error("provider advertises iss parameter: callback without it must fail")
	}
	fl = start(t, p, f, false)
	q := fl.query()
	q.Set("iss", "https://evil.example")
	if _, _, err := finish(p, fl, q); err == nil {
		t.Error("wrong iss parameter must fail")
	}
	fl = start(t, p, f, false)
	q = fl.query()
	q.Set("iss", f.issuer())
	if _, _, err := finish(p, fl, q); err != nil {
		t.Errorf("right iss parameter: %v", err)
	}
}

func TestCodeIsSingleUseAndErrorsDoNotLeak(t *testing.T) {
	p, f, _ := setup(t, nil)
	fl := start(t, p, f, false)
	if _, _, err := finish(p, fl, fl.query()); err != nil {
		t.Fatal(err)
	}
	// Replaying the same callback: the cookie is still in this test browser, the code is spent.
	_, _, err := finish(p, fl, fl.query())
	if err == nil {
		t.Fatal("replayed code must fail")
	}
	f.set(func(f *fakeProvider) { f.tokenStatus = 400 })
	fl = start(t, p, f, false)
	_, _, err = finish(p, fl, fl.query())
	if err == nil {
		t.Fatal("want token endpoint error")
	}
	for _, s := range []string{fl.code, f.secret, fl.state} {
		if strings.Contains(err.Error(), s) {
			t.Fatalf("error %q leaks a secret value", err)
		}
	}
	if !strings.Contains(err.Error(), "invalid_grant") {
		t.Errorf("error %q should name the OAuth error code", err)
	}
}

func TestNewValidation(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	base := Config{Issuer: "https://id.example", ClientID: "c", RedirectURL: "https://app.example/cb", CookieKey: key}
	tests := []struct {
		name string
		edit func(c *Config)
		ok   bool
	}{
		{"ok", func(c *Config) {}, true},
		{"http localhost ok", func(c *Config) { c.Issuer = "http://localhost:9000"; c.RedirectURL = "http://127.0.0.1:8080/cb" }, true},
		{"http remote issuer", func(c *Config) { c.Issuer = "http://id.example" }, false},
		{"relative redirect", func(c *Config) { c.RedirectURL = "/cb" }, false},
		{"no client id", func(c *Config) { c.ClientID = "" }, false},
		{"short cookie key", func(c *Config) { c.CookieKey = key[:16] }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := base
			tt.edit(&c)
			p, err := New(c)
			if (err == nil) != tt.ok {
				t.Fatalf("err = %v, want ok=%v", err, tt.ok)
			}
			if err == nil && p.DisplayName() == "" {
				t.Error("display name should default to the issuer host")
			}
		})
	}
}

func mustQuery(t *testing.T, raw string) url.Values {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}

func TestJWKSExpiry(t *testing.T) {
	p, f, clk := setup(t, nil)
	if _, err := signIn(t, p, f); err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeProvider) { f.jwksUnavailable = true })
	clk.Advance(time.Hour)
	if _, err := signIn(t, p, f); err != nil || f.jwksFetches != 2 {
		t.Fatalf("stale fallback: fetches %d, err %v", f.jwksFetches, err)
	}
	clk.Advance(23 * time.Hour)
	if _, err := signIn(t, p, f); err == nil {
		t.Fatal("accepted key 24 hours after last successful refresh")
	}
	clk.Advance(jwksMinRefresh)
	f.set(func(f *fakeProvider) { f.jwksUnavailable = false; f.published = nil })
	if _, err := signIn(t, p, f); err == nil {
		t.Fatal("accepted key removed from refreshed set")
	}
}
