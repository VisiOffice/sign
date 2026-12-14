package oidc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

type authMethod int

const (
	authBasic authMethod = iota // client_secret_basic
	authPost                    // client_secret_post
	authNone                    // public client
)

type metadata struct {
	Issuer                   string   `json:"issuer"`
	AuthorizationEndpoint    string   `json:"authorization_endpoint"`
	TokenEndpoint            string   `json:"token_endpoint"`
	UserinfoEndpoint         string   `json:"userinfo_endpoint"`
	JWKSURI                  string   `json:"jwks_uri"`
	TokenEndpointAuthMethods []string `json:"token_endpoint_auth_methods_supported"`
	CodeChallengeMethods     []string `json:"code_challenge_methods_supported"`
	IDTokenSigningAlgs       []string `json:"id_token_signing_alg_values_supported"`
	AuthorizationResponseIss bool     `json:"authorization_response_iss_parameter_supported"`

	auth authMethod
}

// metadata returns the provider's discovery document, fetching it on first use. A failed fetch
// is not cached, so the next sign-in retries.
func (p *Provider) metadata(ctx context.Context) (*metadata, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.meta != nil {
		return p.meta, nil
	}
	m, err := p.discover(ctx)
	if err != nil {
		return nil, err
	}
	p.meta = m
	return m, nil
}

func (p *Provider) discover(ctx context.Context) (*metadata, error) {
	u := strings.TrimSuffix(p.cfg.Issuer, "/") + "/.well-known/openid-configuration"
	var m metadata
	if err := p.getJSON(ctx, u, "", &m); err != nil {
		return nil, fmt.Errorf("oidc discovery: %w", err)
	}
	if m.Issuer != p.cfg.Issuer {
		return nil, fmt.Errorf("oidc discovery: issuer %q does not match configured issuer %q", m.Issuer, p.cfg.Issuer)
	}
	for name, v := range map[string]string{
		"authorization_endpoint": m.AuthorizationEndpoint,
		"token_endpoint":         m.TokenEndpoint,
		"jwks_uri":               m.JWKSURI,
	} {
		if err := checkURL(v); err != nil {
			return nil, fmt.Errorf("oidc discovery: %s: %w", name, err)
		}
	}
	if m.UserinfoEndpoint != "" {
		if err := checkURL(m.UserinfoEndpoint); err != nil {
			return nil, fmt.Errorf("oidc discovery: userinfo_endpoint: %w", err)
		}
	}
	// Absent means unknown; present without S256 means the provider says it cannot do PKCE.
	if len(m.CodeChallengeMethods) > 0 && !slices.Contains(m.CodeChallengeMethods, "S256") {
		return nil, errors.New("oidc discovery: provider does not support PKCE S256")
	}
	// Absent defaults to RS256 (OpenID Connect Discovery 1.0, section 3).
	if len(m.IDTokenSigningAlgs) > 0 &&
		!slices.Contains(m.IDTokenSigningAlgs, "RS256") && !slices.Contains(m.IDTokenSigningAlgs, "ES256") {
		return nil, errors.New("oidc discovery: provider signs ID tokens with neither RS256 nor ES256")
	}
	switch {
	case p.cfg.ClientSecret == "":
		m.auth = authNone
	case len(m.TokenEndpointAuthMethods) == 0 || slices.Contains(m.TokenEndpointAuthMethods, "client_secret_basic"):
		m.auth = authBasic // the default when absent
	case slices.Contains(m.TokenEndpointAuthMethods, "client_secret_post"):
		m.auth = authPost
	default:
		return nil, errors.New("oidc discovery: provider supports neither client_secret_basic nor client_secret_post")
	}
	return &m, nil
}

// getJSON GETs u and decodes a 200 JSON response. bearer, when set, is sent as a bearer token.
func (p *Provider) getJSON(ctx context.Context, u, bearer string, dest any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return fmt.Errorf("building request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("fetching %s: %w", u, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return fmt.Errorf("reading %s: %w", u, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetching %s: status %d", u, resp.StatusCode)
	}
	if err := json.Unmarshal(body, dest); err != nil {
		return fmt.Errorf("decoding %s: %w", u, err)
	}
	return nil
}

// keyCache holds the provider's JWKS. Refresh after an hour or on an unknown key. A failed
// refresh is throttled separately and never extends the 24-hour hard expiry.
type keyCache struct {
	mu        sync.Mutex
	set       *jose.JSONWebKeySet
	fetched   time.Time
	attempted time.Time
}

// verificationKeys returns the public keys that may have signed a token with this kid and alg.
func (p *Provider) verificationKeys(ctx context.Context, meta *metadata, kid string, alg jose.SignatureAlgorithm) ([]any, error) {
	c := &p.keys
	c.mu.Lock()
	defer c.mu.Unlock()
	now := p.now()
	var cached []any
	if c.set != nil {
		cached = matchingKeys(c.set, kid, alg)
		if len(cached) > 0 && now.Sub(c.fetched) < time.Hour {
			return cached, nil
		}
	}
	if now.Sub(c.attempted) < jwksMinRefresh {
		if len(cached) > 0 && now.Sub(c.fetched) < 24*time.Hour {
			return cached, nil
		}
		return nil, errors.New("oidc: no current provider key matches the ID token")
	}
	c.attempted = now
	var set jose.JSONWebKeySet
	if err := p.getJSON(ctx, meta.JWKSURI, "", &set); err != nil {
		if len(cached) > 0 && p.now().Sub(c.fetched) < 24*time.Hour {
			return cached, nil
		}
		return nil, fmt.Errorf("oidc jwks: %w", err)
	}
	c.set, c.fetched = &set, p.now()
	keys := matchingKeys(c.set, kid, alg)
	if len(keys) == 0 {
		return nil, errors.New("oidc: no provider key matches the ID token")
	}
	return keys, nil
}

// matchingKeys returns the public keys in set usable for alg: right type and size, use "sig" or
// unset, alg equal or unset, and kid equal (or any kid when the token names none).
func matchingKeys(set *jose.JSONWebKeySet, kid string, alg jose.SignatureAlgorithm) []any {
	var out []any
	for _, k := range set.Keys {
		if kid != "" && k.KeyID != kid {
			continue
		}
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if k.Algorithm != "" && k.Algorithm != string(alg) {
			continue
		}
		pub := k.Public()
		switch key := pub.Key.(type) {
		case *rsa.PublicKey:
			if alg == jose.RS256 && key.N.BitLen() >= 2048 {
				out = append(out, key)
			}
		case *ecdsa.PublicKey:
			if alg == jose.ES256 && key.Curve == elliptic.P256() {
				out = append(out, key)
			}
		}
	}
	return out
}
