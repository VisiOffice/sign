package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	josejson "github.com/go-jose/go-jose/v4/json"
)

const (
	logoutEvent    = "http://schemas.openid.net/event/backchannel-logout"
	logoutLifetime = 24 * time.Hour // acceptance and replay window for tokens without exp
)

var errInvalidLogout = errors.New("oidc: invalid logout token")

// LogoutToken identifies the sessions to revoke and the token ID to consume until ExpiresAt.
type LogoutToken struct {
	Issuer, Subject, SessionID string
	ID                         string
	ExpiresAt                  time.Time
}

// VerifyLogoutToken verifies a signed OpenID Connect Back-Channel Logout 1.0 token.
// The caller must atomically consume its ID and revoke the matching sessions.
func (p *Provider) VerifyLogoutToken(ctx context.Context, raw string) (*LogoutToken, error) {
	meta, err := p.metadata(ctx)
	if err != nil {
		return nil, err
	}
	payload, hdr, err := p.verifySignature(ctx, meta, raw)
	if err != nil {
		return nil, err
	}
	algs := meta.IDTokenSigningAlgs
	if (len(algs) == 0 && hdr.Algorithm != string(jose.RS256)) ||
		(len(algs) > 0 && !slices.Contains(algs, hdr.Algorithm)) {
		return nil, errInvalidLogout
	}
	typ, _ := hdr.ExtraHeaders[jose.HeaderType].(string)
	if typ != "logout+jwt" && typ != "application/logout+jwt" {
		return nil, errInvalidLogout
	}
	var c struct {
		Iss    string                     `json:"iss"`
		Aud    audience                   `json:"aud"`
		Sub    logoutIdentifier           `json:"sub"`
		SID    logoutIdentifier           `json:"sid"`
		JTI    string                     `json:"jti"`
		Iat    logoutDate                 `json:"iat"`
		Exp    logoutDate                 `json:"exp"`
		Nbf    logoutDate                 `json:"nbf"`
		Nonce  json.RawMessage            `json:"nonce"`
		Events map[string]json.RawMessage `json:"events"`
	}
	// JWT claim names are case-sensitive. Reject duplicate claims as ambiguous.
	if err := josejson.Unmarshal(payload, &c); err != nil ||
		c.Iss != p.cfg.Issuer || !slices.Contains(c.Aud, p.cfg.ClientID) ||
		(c.Sub == "" && c.SID == "") || c.JTI == "" || c.Nonce != nil {
		return nil, errInvalidLogout
	}
	var event map[string]json.RawMessage
	if err := json.Unmarshal(c.Events[logoutEvent], &event); err != nil || event == nil {
		return nil, errInvalidLogout
	}
	now := p.now()
	if c.Iat.IsZero() || c.Iat.After(now.Add(clockSkew)) || c.Nbf.After(now.Add(clockSkew)) {
		return nil, errInvalidLogout
	}
	expires := c.Exp.Time
	if expires.IsZero() {
		expires = c.Iat.Add(logoutLifetime)
	}
	if !now.Before(expires) {
		return nil, errInvalidLogout
	}
	return &LogoutToken{Issuer: c.Iss, Subject: string(c.Sub), SessionID: string(c.SID), ID: c.JTI, ExpiresAt: expires}, nil
}

// An explicitly empty or null sid must never broaden a logout to all sessions of a subject.
type logoutIdentifier string

func (id *logoutIdentifier) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil || s == "" {
		return errInvalidLogout
	}
	*id = logoutIdentifier(s)
	return nil
}

// logoutDate decodes a present NumericDate, including fractional seconds. A missing claim
// leaves the zero value. Limit the range to timestamps representable on both databases.
type logoutDate struct{ time.Time }

func (d *logoutDate) UnmarshalJSON(b []byte) error {
	var seconds *float64
	if err := json.Unmarshal(b, &seconds); err != nil || seconds == nil || *seconds < 0 || *seconds >= 253402300800 {
		return errInvalidLogout
	}
	whole, fraction := math.Modf(*seconds)
	d.Time = time.Unix(int64(whole), int64(fraction*1e9)).UTC().Truncate(time.Microsecond)
	return nil
}
