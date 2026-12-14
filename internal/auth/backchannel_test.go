package auth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

const testLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// logoutProvider serves discovery, JWKS and code exchange entirely in memory.
type logoutProvider struct {
	issuer  string
	key     *ecdsa.PrivateKey
	idToken string
}

func newLogoutProvider(t *testing.T, issuer string) *logoutProvider {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &logoutProvider{issuer: issuer, key: key}
}

func (p *logoutProvider) RoundTrip(req *http.Request) (*http.Response, error) {
	var body any
	switch req.URL.String() {
	case p.issuer + "/.well-known/openid-configuration":
		body = map[string]any{"issuer": p.issuer, "authorization_endpoint": p.issuer + "/authorize",
			"token_endpoint": p.issuer + "/token", "jwks_uri": p.issuer + "/keys", "id_token_signing_alg_values_supported": []string{"ES256"}}
	case p.issuer + "/keys":
		body = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &p.key.PublicKey, Use: "sig", Algorithm: "ES256"}}}
	case p.issuer + "/token":
		body = map[string]string{"id_token": p.idToken}
	default:
		return nil, fmt.Errorf("unexpected provider request to %s", req.URL.Path)
	}
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(b))}, nil
}

func (p *logoutProvider) sign(t *testing.T, typ string, claims map[string]any) string {
	t.Helper()
	opts := &jose.SignerOptions{}
	if typ != "" {
		opts.WithType(jose.ContentType(typ))
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: p.key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(body)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func (p *logoutProvider) harness(t *testing.T, db *store.DB) *harness {
	h := newHarness(t, db, harnessOpts{oidcClient: &http.Client{Transport: p}, mutate: func(c *config.Config) {
		c.Auth.OIDC = config.OIDC{Issuer: p.issuer, ClientID: "visisign", NewUsers: "open"}
	}})
	// The provider issues tokens against wall time. Match the replay store clock.
	h.clock.t = time.Now().UTC()
	return h
}

func (p *logoutProvider) signIn(t *testing.T, h *harness, sub, sid string) *browser {
	t.Helper()
	b := h.browser()
	start := b.do("GET", "/auth/oidc/start", nil)
	wantStatus(t, start, http.StatusFound)
	u, err := url.Parse(start.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	claims := map[string]any{"iss": p.issuer, "aud": "visisign", "sub": sub, "nonce": u.Query().Get("nonce"),
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
	if sid != "" {
		claims["sid"] = sid
	}
	p.idToken = p.sign(t, "JWT", claims)
	callback := b.do("GET", "/auth/oidc/callback?code=test&state="+url.QueryEscape(u.Query().Get("state")), nil)
	if callback.Header().Get("Location") != "/" || b.session() == "" {
		t.Fatal("OIDC callback failed", callback.Header().Get("Location"))
	}
	return b
}

func (p *logoutProvider) claims(jti string) map[string]any {
	return map[string]any{"iss": p.issuer, "aud": []string{"another-client", "visisign"}, "iat": time.Now().Unix(),
		"jti": jti, "events": map[string]any{testLogoutEvent: map[string]any{}}}
}

func postLogout(h *harness, raw string) *httptest.ResponseRecorder {
	form := url.Values{"logout_token": {raw}}
	return h.browser().do("POST", backchannelLogoutPath, form.Encode(), "Content-Type", "application/x-www-form-urlencoded", "Origin", "https://provider.example")
}

func TestBackchannelLogout(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		p := newLogoutProvider(t, "https://id.example")
		h := p.harness(t, db)
		opts := decode[map[string]any](t, h.browser().do("GET", "/api/auth/options", nil))
		if opts["backchannel_logout_uri"] != testBase+backchannelLogoutPath {
			t.Fatal("wrong logout URI", opts)
		}

		first := p.signIn(t, h, "alice", "phone")
		second := p.signIn(t, h, "alice", "desktop")
		noSID := p.signIn(t, h, "alice", "")
		bob := p.signIn(t, h, "bob", "tablet")
		other := newLogoutProvider(t, "https://second.example")
		foreign := other.signIn(t, other.harness(t, db), "alice", "phone")

		// Sign in to Alice's very same VisiSign account through a built-in link.
		me := decode[meResponse](t, first.do("GET", "/api/me", nil))
		link, err := h.a.newSignInLink(t.Context(), db, me.User.ID, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		builtin := h.browser()
		builtin.do("POST", pathOf(t, link), nil)

		check := func(b *browser, status int) {
			t.Helper()
			wantStatus(t, b.do("GET", "/api/protected", nil), status)
		}
		valid := func(raw string) {
			t.Helper()
			rec := postLogout(h, raw)
			wantStatus(t, rec, http.StatusOK)
			if rec.Header().Get("Cache-Control") != "no-store" || len(rec.Result().Cookies()) != 0 {
				t.Fatal("unexpected logout headers", rec.Header())
			}
		}

		c := p.claims("one")
		c["sid"], c["sub"] = "phone", "alice"
		raw := p.sign(t, "logout+jwt", c)
		valid(raw)
		check(first, 401)
		for _, b := range []*browser{second, noSID, bob, builtin, foreign} {
			check(b, 200)
		}

		replacement := p.signIn(t, h, "alice", "phone")
		wantStatus(t, postLogout(h, raw), http.StatusBadRequest)
		check(replacement, 200)

		c = p.claims("two")
		c["sub"], c["exp"] = "alice", time.Now().Add(time.Hour).Unix()
		valid(p.sign(t, "application/logout+jwt", c))
		for _, b := range []*browser{second, noSID, replacement} {
			check(b, 401)
		}
		for _, b := range []*browser{bob, builtin, foreign} {
			check(b, 200)
		}

		c = p.claims("three")
		c["sid"] = "already-signed-out"
		valid(p.sign(t, "logout+jwt", c))
		h.assertNoLeak(raw, p.idToken)
	})
}

func TestBackchannelLogoutInvalid(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		p := newLogoutProvider(t, "https://id.example")
		h := p.harness(t, db)
		b := p.signIn(t, h, "alice", "phone")
		c := p.claims("attempt")
		c["sub"] = "alice"
		baseline := postLogout(h, "malformed")
		wantStatus(t, baseline, 400)
		rejected := func(t *testing.T, raw string) {
			t.Helper()
			rec := postLogout(h, raw)
			wantStatus(t, rec, 400)
			if rec.Body.String() != baseline.Body.String() {
				t.Error("invalid token responses differ")
			}
			wantStatus(t, b.do("GET", "/api/protected", nil), 200)
			h.assertNoLeak(raw)
		}
		for _, tc := range []struct {
			name, claim string
			value       any
		}{
			{"wrong issuer", "iss", "https://other.example"}, {"wrong audience", "aud", "other"},
			{"missing events", "events", nil}, {"wrong event", "events", map[string]any{"other": map[string]any{}}},
			{"null event", "events", map[string]any{testLogoutEvent: nil}}, {"array event", "events", map[string]any{testLogoutEvent: []any{}}},
			{"nonce", "nonce", "unexpected"}, {"empty nonce", "nonce", ""},
			{"expired", "exp", time.Now().Add(-time.Second).Unix()}, {"future iat", "iat", time.Now().Add(time.Hour).Unix()},
			{"stale without exp", "iat", time.Now().Add(-25 * time.Hour).Unix()}, {"missing iat", "iat", nil},
			{"not yet valid", "nbf", time.Now().Add(time.Hour).Unix()},
			{"missing subject and sid", "sub", nil}, {"missing jti", "jti", nil}, {"empty sid with subject", "sid", ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				claims := maps.Clone(c)
				if tc.value == nil {
					delete(claims, tc.claim)
				} else {
					claims[tc.claim] = tc.value
				}
				rejected(t, p.sign(t, "logout+jwt", claims))
			})
		}
		for _, field := range []string{"exp", "sid", "nonce"} {
			claims := maps.Clone(c)
			claims[field] = nil
			rejected(t, p.sign(t, "logout+jwt", claims))
		}
		rejected(t, p.sign(t, "JWT", c))
		rejected(t, p.sign(t, "", c))
		rejected(t, newLogoutProvider(t, p.issuer).sign(t, "logout+jwt", c))
		b64 := base64.RawURLEncoding.EncodeToString
		body, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		rejected(t, b64([]byte(`{"alg":"none","typ":"logout+jwt"}`))+"."+b64(body)+".")
		raw := p.sign(t, "logout+jwt", c)
		wantStatus(t, h.browser().do("POST", backchannelLogoutPath+"?logout_token="+raw, nil), 400)
		wantStatus(t, h.browser().do("POST", backchannelLogoutPath, strings.Repeat("a", 65537), "Content-Type", "application/x-www-form-urlencoded"), 400)
		wantStatus(t, b.do("GET", "/api/protected", nil), 200)
		// Rejections must not have consumed the jti.
		wantStatus(t, postLogout(h, raw), 200)
	})
}

func TestBackchannelLogoutConcurrentReplay(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		p := newLogoutProvider(t, "https://id.example")
		h := p.harness(t, db)
		b := p.signIn(t, h, "alice", "phone")
		c := p.claims("concurrent")
		c["sid"] = "phone"
		form := url.Values{"logout_token": {p.sign(t, "logout+jwt", c)}}.Encode()
		start := make(chan struct{})
		status := make(chan int, 2)
		for range 2 {
			go func() {
				req := httptest.NewRequest("POST", backchannelLogoutPath, strings.NewReader(form))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rec := httptest.NewRecorder()
				<-start
				h.mux.ServeHTTP(rec, req)
				status <- rec.Code
			}()
		}
		close(start)
		count := map[int]int{}
		for range 2 {
			count[<-status]++
		}
		if count[200] != 1 || count[400] != 1 {
			t.Fatalf("concurrent logout statuses: %v", count)
		}
		wantStatus(t, b.do("GET", "/api/protected", nil), http.StatusUnauthorized)
	})
}

func TestBackchannelLogoutDisabled(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		h := newHarness(t, db, harnessOpts{})
		wantStatus(t, postLogout(h, "unused"), http.StatusNotImplemented)
		opts := decode[map[string]any](t, h.browser().do("GET", "/api/auth/options", nil))
		if _, ok := opts["backchannel_logout_uri"]; ok {
			t.Error("advertised disabled logout endpoint")
		}
	})
}
