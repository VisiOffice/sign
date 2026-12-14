package oidc

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	IDToken     string `json:"id_token"`
}

// exchange trades the authorization code for tokens. Errors never include the code, the
// verifier, the client secret or the response body.
func (p *Provider) exchange(ctx context.Context, meta *metadata, code, verifier string) (*tokenResponse, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {p.cfg.RedirectURL},
		"code_verifier": {verifier},
	}
	switch meta.auth {
	case authPost:
		form.Set("client_id", p.cfg.ClientID)
		form.Set("client_secret", p.cfg.ClientSecret)
	case authNone:
		form.Set("client_id", p.cfg.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, meta.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("oidc token: building request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if meta.auth == authBasic {
		// RFC 6749 section 2.3.1: both parts are form-encoded before Basic encoding.
		req.SetBasicAuth(url.QueryEscape(p.cfg.ClientID), url.QueryEscape(p.cfg.ClientSecret))
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc token: calling token endpoint: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("oidc token: reading response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &e)
		return nil, fmt.Errorf("oidc token: status %d, error %q", resp.StatusCode, safeCode(e.Error))
	}
	var tok tokenResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		return nil, errors.New("oidc token: response is not valid JSON")
	}
	if tok.IDToken == "" {
		return nil, errors.New("oidc token: response has no id_token")
	}
	if tok.AccessToken != "" && !strings.EqualFold(tok.TokenType, "Bearer") {
		return nil, errors.New("oidc token: token_type is not Bearer")
	}
	return &tok, nil
}

// idClaims are the ID token claims this package reads.
type idClaims struct {
	Iss           string   `json:"iss"`
	Sub           string   `json:"sub"`
	SID           string   `json:"sid"`
	Aud           audience `json:"aud"`
	Azp           string   `json:"azp"`
	Exp           *float64 `json:"exp"`
	Iat           *float64 `json:"iat"`
	Nbf           *float64 `json:"nbf"`
	Nonce         string   `json:"nonce"`
	AtHash        string   `json:"at_hash"`
	Email         string   `json:"email"`
	EmailVerified flexBool `json:"email_verified"`
	Name          string   `json:"name"`
	GivenName     string   `json:"given_name"`
	FamilyName    string   `json:"family_name"`
}

func (c *idClaims) displayName() string {
	if c.Name != "" {
		return c.Name
	}
	return strings.TrimSpace(c.GivenName + " " + c.FamilyName)
}

// audience is the aud claim: one string or an array of strings.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return errors.New("aud is neither a string nor an array of strings")
	}
	*a = many
	return nil
}

// flexBool accepts true/false and, as some providers send, "true"/"false".
type flexBool bool

func (f *flexBool) UnmarshalJSON(b []byte) error {
	var v bool
	if json.Unmarshal(b, &v) == nil {
		*f = flexBool(v)
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New("email_verified is not a boolean")
	}
	*f = flexBool(s == "true")
	return nil
}

var allowedAlgs = []jose.SignatureAlgorithm{jose.RS256, jose.ES256}

// verifySignature authenticates a compact token with the configured provider's signing keys.
func (p *Provider) verifySignature(ctx context.Context, meta *metadata, raw string) ([]byte, jose.Header, error) {
	jws, err := jose.ParseSignedCompact(raw, allowedAlgs)
	if err != nil || len(jws.Signatures) != 1 {
		return nil, jose.Header{}, errors.New("oidc: invalid signed token")
	}
	hdr := jws.Signatures[0].Protected
	keys, err := p.verificationKeys(ctx, meta, hdr.KeyID, jose.SignatureAlgorithm(hdr.Algorithm))
	if err != nil {
		return nil, jose.Header{}, err
	}
	for _, key := range keys {
		if payload, err := jws.Verify(key); err == nil {
			return payload, hdr, nil
		}
	}
	return nil, jose.Header{}, errors.New("oidc: signature does not verify")
}

// verifyIDToken checks the ID token's signature against the provider's JWKS and its claims
// (OpenID Connect Core 1.0, section 3.1.3.7).
func (p *Provider) verifyIDToken(ctx context.Context, meta *metadata, raw, nonce, accessToken string) (*idClaims, error) {
	payload, _, err := p.verifySignature(ctx, meta, raw)
	if err != nil {
		return nil, err
	}
	var c idClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, fmt.Errorf("oidc id token: decoding claims: %w", err)
	}
	if c.Iss != p.cfg.Issuer {
		return nil, errors.New("oidc id token: wrong issuer")
	}
	if c.Sub == "" {
		return nil, errors.New("oidc id token: no subject")
	}
	if !slices.Contains(c.Aud, p.cfg.ClientID) {
		return nil, errors.New("oidc id token: not issued to this client")
	}
	if c.Azp != "" && c.Azp != p.cfg.ClientID {
		return nil, errors.New("oidc id token: authorized party is another client")
	}
	if len(c.Aud) > 1 && c.Azp == "" {
		return nil, errors.New("oidc id token: several audiences and no authorized party")
	}
	now := p.now()
	if c.Exp == nil || now.After(unixTime(*c.Exp).Add(clockSkew)) {
		return nil, errors.New("oidc id token: expired")
	}
	if c.Iat == nil || unixTime(*c.Iat).After(now.Add(clockSkew)) {
		return nil, errors.New("oidc id token: missing or future issued-at")
	}
	if c.Nbf != nil && unixTime(*c.Nbf).After(now.Add(clockSkew)) {
		return nil, errors.New("oidc id token: not yet valid")
	}
	if c.Nonce == "" || !hmac.Equal([]byte(c.Nonce), []byte(nonce)) {
		return nil, errors.New("oidc id token: nonce mismatch")
	}
	// at_hash is optional in the code flow; when present it must match. Both allowed algs use SHA-256.
	if c.AtHash != "" && accessToken != "" {
		h := sha256.Sum256([]byte(accessToken))
		want := base64.RawURLEncoding.EncodeToString(h[:len(h)/2])
		if !hmac.Equal([]byte(c.AtHash), []byte(want)) {
			return nil, errors.New("oidc id token: at_hash does not match the access token")
		}
	}
	return &c, nil
}

// userinfo fetches the userinfo endpoint and fills email, email_verified and name. Its subject
// must equal the ID token's (OpenID Connect Core 1.0, section 5.3.2).
func (p *Provider) userinfo(ctx context.Context, meta *metadata, accessToken string, id *Identity) error {
	var c idClaims
	if err := p.getJSON(ctx, meta.UserinfoEndpoint, accessToken, &c); err != nil {
		return fmt.Errorf("oidc userinfo: %w", err)
	}
	if c.Sub != id.Subject {
		return errors.New("oidc userinfo: subject does not match the ID token")
	}
	if c.Email != "" {
		id.Email, id.EmailVerified = c.Email, bool(c.EmailVerified)
	}
	if n := c.displayName(); n != "" {
		id.Name = n
	}
	return nil
}

func unixTime(f float64) time.Time {
	return time.Unix(int64(f), 0)
}
