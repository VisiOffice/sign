package oidc

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
)

// The state cookie carries state, nonce and PKCE verifier between Begin and Callback. It is
// signed (HMAC-SHA256), not encrypted: none of its contents is a long-lived secret, and the
// verifier is useless without the single-use code, which only this browser receives. Each flow
// gets its own cookie, named after its state, so sign-ins in several tabs do not clobber each
// other. The __Host- prefix pins it to this host, path "/" and Secure.

const cookiePrefix = "__Host-visisign-oidc-"

type flowState struct {
	Issuer   string `json:"iss"`
	ClientID string `json:"cid"`
	State    string `json:"st"`
	Nonce    string `json:"n"`
	Verifier string `json:"cv"`
	Expires  int64  `json:"exp"`
}

// deriveCookieKey separates this use of the caller's key from any other use of it.
func deriveCookieKey(key []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("visisign oidc state cookie v1"))
	return m.Sum(nil)
}

func cookieName(state string) string {
	if len(state) > 16 {
		state = state[:16]
	}
	return cookiePrefix + state
}

func (p *Provider) stateCookie(st flowState) *http.Cookie {
	payload, _ := json.Marshal(st) // only strings, ints and bools: cannot fail
	enc := base64.RawURLEncoding.EncodeToString(payload)
	return &http.Cookie{
		Name:     cookieName(st.State),
		Value:    enc + "." + base64.RawURLEncoding.EncodeToString(p.mac(enc)),
		Path:     "/",
		MaxAge:   int(stateTTL.Seconds()),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	}
}

func clearCookie(state string) *http.Cookie {
	return &http.Cookie{
		Name:     cookieName(state),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	}
}

func (p *Provider) mac(s string) []byte {
	m := hmac.New(sha256.New, p.cookieKey)
	m.Write([]byte(s))
	return m.Sum(nil)
}

// readState returns the flow state for the callback's state parameter, or ErrInvalidState.
func (p *Provider) readState(r *http.Request, state string) (flowState, error) {
	var st flowState
	if len(state) < 32 {
		return st, ErrInvalidState
	}
	c, err := r.Cookie(cookieName(state))
	if err != nil {
		return st, ErrInvalidState
	}
	enc, sig, ok := strings.Cut(c.Value, ".")
	if !ok {
		return st, ErrInvalidState
	}
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(got, p.mac(enc)) {
		return st, ErrInvalidState
	}
	payload, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil || json.Unmarshal(payload, &st) != nil {
		return st, ErrInvalidState
	}
	if !hmac.Equal([]byte(st.State), []byte(state)) ||
		st.Issuer != p.cfg.Issuer || st.ClientID != p.cfg.ClientID ||
		p.now().Unix() > st.Expires || st.Nonce == "" || st.Verifier == "" {
		return st, ErrInvalidState
	}
	return st, nil
}

// randomToken returns 256 random bits, base64url without padding (43 characters, which also
// meets the PKCE verifier length rules).
func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand.Read never fails (it aborts the program instead)
	return base64.RawURLEncoding.EncodeToString(b)
}

func pkceChallenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}
