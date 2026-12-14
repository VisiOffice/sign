package oidc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// clock is a settable time source shared by the fake provider and the Provider under test.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type fakeKey struct {
	kid  string
	alg  jose.SignatureAlgorithm
	priv any
}

func newRSAKey(t *testing.T, kid string) fakeKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return fakeKey{kid: kid, alg: jose.RS256, priv: k}
}

func newECKey(t *testing.T, kid string) fakeKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return fakeKey{kid: kid, alg: jose.ES256, priv: k}
}

func (k fakeKey) public() jose.JSONWebKey {
	var pub any
	switch p := k.priv.(type) {
	case *rsa.PrivateKey:
		pub = &p.PublicKey
	case *ecdsa.PrivateKey:
		pub = &p.PublicKey
	}
	return jose.JSONWebKey{Key: pub, KeyID: k.kid, Algorithm: string(k.alg), Use: "sig"}
}

type authRequest struct {
	clientID, redirectURI, challenge, nonce string
}

// fakeProvider is an in-process OIDC provider that issues real signed tokens.
type fakeProvider struct {
	t      *testing.T
	srv    *httptest.Server
	clock  *clock
	client string
	secret string

	mu sync.Mutex
	// Knobs, set by tests before a sign-in.
	discoveryIssuer string   // issuer in the discovery document; default the server URL
	authMethods     []string // token_endpoint_auth_methods_supported; nil omits it
	respIss         bool     // authorization_response_iss_parameter_supported
	published       []fakeKey
	signer          fakeKey
	mutate          func(claims map[string]any)        // edits ID token claims before signing
	rawToken        func(claims map[string]any) string // replaces signing entirely
	userinfo        map[string]any                     // userinfo response; nil gives 404
	tokenStatus     int                                // non-zero: token endpoint fails with this status

	// Observations.
	codes           map[string]authRequest
	jwksFetches     int
	jwksUnavailable bool
	authUsed        string // "basic" or "post"
}

func newFakeProvider(t *testing.T, clk *clock) *fakeProvider {
	t.Helper()
	f := &fakeProvider{
		t:      t,
		clock:  clk,
		client: "visisign-test",
		secret: "s3cret:with/odd+chars",
		codes:  map[string]authRequest{},
	}
	k := newRSAKey(t, "rsa-1")
	f.published, f.signer = []fakeKey{k}, k
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", f.discovery)
	mux.HandleFunc("GET /jwks", f.jwks)
	mux.HandleFunc("POST /token", f.token)
	mux.HandleFunc("GET /userinfo", f.userinfoHandler)
	f.srv = httptest.NewTLSServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeProvider) issuer() string { return f.srv.URL }

func (f *fakeProvider) discovery(w http.ResponseWriter, _ *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	iss := f.discoveryIssuer
	if iss == "" {
		iss = f.issuer()
	}
	doc := map[string]any{
		"issuer":                                iss,
		"authorization_endpoint":                f.issuer() + "/authorize?tenant=x",
		"token_endpoint":                        f.issuer() + "/token",
		"userinfo_endpoint":                     f.issuer() + "/userinfo",
		"jwks_uri":                              f.issuer() + "/jwks",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256", "ES256"},
		"code_challenge_methods_supported":      []string{"S256"},
	}
	if f.authMethods != nil {
		doc["token_endpoint_auth_methods_supported"] = f.authMethods
	}
	if f.respIss {
		doc["authorization_response_iss_parameter_supported"] = true
	}
	writeJSON(w, http.StatusOK, doc)
}

func (f *fakeProvider) jwks(w http.ResponseWriter, _ *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.jwksFetches++
	if f.jwksUnavailable {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	var set jose.JSONWebKeySet
	for _, k := range f.published {
		set.Keys = append(set.Keys, k.public())
	}
	writeJSON(w, http.StatusOK, set)
}

// authorize plays the provider's authorization endpoint: it checks the request the Provider
// built and returns the code the browser would carry back.
func (f *fakeProvider) authorize(authURL string) (state, code string) {
	f.t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		f.t.Fatal(err)
	}
	q := u.Query()
	want := map[string]string{
		"tenant":                "x", // endpoint's own query is kept
		"response_type":         "code",
		"client_id":             f.client,
		"code_challenge_method": "S256",
	}
	for k, v := range want {
		if q.Get(k) != v {
			f.t.Fatalf("authorize %s = %q, want %q", k, q.Get(k), v)
		}
	}
	for _, k := range []string{"state", "nonce", "code_challenge", "redirect_uri", "scope"} {
		if q.Get(k) == "" {
			f.t.Fatalf("authorize: missing %s", k)
		}
	}
	code = randomToken()
	f.mu.Lock()
	f.codes[code] = authRequest{
		clientID:    q.Get("client_id"),
		redirectURI: q.Get("redirect_uri"),
		challenge:   q.Get("code_challenge"),
		nonce:       q.Get("nonce"),
	}
	f.mu.Unlock()
	return q.Get("state"), code
}

func (f *fakeProvider) token(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := r.ParseForm(); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	if f.tokenStatus != 0 {
		writeJSON(w, f.tokenStatus, map[string]string{
			"error":             "invalid_grant",
			"error_description": "code " + r.PostForm.Get("code") + " is bad",
		})
		return
	}
	// Client authentication, as discovery advertised.
	var id, secret string
	if u, p, ok := r.BasicAuth(); ok {
		id, _ = url.QueryUnescape(u)
		secret, _ = url.QueryUnescape(p)
		f.authUsed = "basic"
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
		f.authUsed = "post"
	}
	if id != f.client || secret != f.secret {
		writeJSON(w, 401, map[string]string{"error": "invalid_client"})
		return
	}
	code := r.PostForm.Get("code")
	ar, ok := f.codes[code]
	delete(f.codes, code) // single use
	if !ok || r.PostForm.Get("grant_type") != "authorization_code" ||
		r.PostForm.Get("redirect_uri") != ar.redirectURI || ar.clientID != id {
		writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
		return
	}
	if pkceChallenge(r.PostForm.Get("code_verifier")) != ar.challenge {
		writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
		return
	}
	access := randomToken()
	ath := sha256.Sum256([]byte(access))
	now := f.clock.Now()
	claims := map[string]any{
		"iss":            f.issuer(),
		"sub":            "user-123",
		"aud":            f.client,
		"exp":            now.Add(5 * time.Minute).Unix(),
		"iat":            now.Unix(),
		"nonce":          ar.nonce,
		"at_hash":        base64.RawURLEncoding.EncodeToString(ath[:16]),
		"email":          "ann@example.com",
		"email_verified": true,
		"name":           "Ann Example",
	}
	if f.mutate != nil {
		f.mutate(claims)
	}
	var idToken string
	if f.rawToken != nil {
		idToken = f.rawToken(claims)
	} else {
		idToken = f.sign(f.signer, claims)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": access,
		"token_type":   "Bearer",
		"expires_in":   300,
		"id_token":     idToken,
	})
}

func (f *fakeProvider) sign(k fakeKey, claims map[string]any) string {
	f.t.Helper()
	opts := (&jose.SignerOptions{}).WithType("JWT")
	if k.kid != "" {
		opts = opts.WithHeader("kid", k.kid)
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: k.alg, Key: k.priv}, opts)
	if err != nil {
		f.t.Fatal(err)
	}
	payload, _ := json.Marshal(claims)
	obj, err := s.Sign(payload)
	if err != nil {
		f.t.Fatal(err)
	}
	out, err := obj.CompactSerialize()
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

func (f *fakeProvider) userinfoHandler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.userinfo == nil {
		http.NotFound(w, r)
		return
	}
	if len(r.Header.Get("Authorization")) < len("Bearer x") {
		w.WriteHeader(401)
		return
	}
	writeJSON(w, http.StatusOK, f.userinfo)
}

func (f *fakeProvider) set(fn func(f *fakeProvider)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
