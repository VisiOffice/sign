package webhook

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Header names and the User-Agent sent with every delivery.
const (
	HeaderSignature = "X-VisiSign-Signature"
	HeaderEvent     = "X-VisiSign-Event"
	HeaderDelivery  = "X-VisiSign-Delivery"
	UserAgent       = "VisiSign-Webhooks/1.0"
)

// SecretPrefix starts every endpoint secret.
const SecretPrefix = "whsec_"

// DefaultTolerance is how far a signature timestamp may be from the receiver's clock when Verify
// is given a tolerance of zero or less.
const DefaultTolerance = 5 * time.Minute

// Verification errors. Verify returns one of these (possibly wrapped); none contains the secret.
var (
	ErrNoSignature       = errors.New("webhook: no signature header")
	ErrBadHeader         = errors.New("webhook: malformed signature header")
	ErrTimestamp         = errors.New("webhook: signature timestamp outside tolerance")
	ErrSignatureMismatch = errors.New("webhook: no matching signature")
)

// NewSecret returns a new endpoint secret: "whsec_" followed by 32 random bytes in hex.
func NewSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating webhook secret: %w", err)
	}
	return SecretPrefix + hex.EncodeToString(b), nil
}

// Sign returns the X-VisiSign-Signature header value for body sent at t:
// "t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<body>")>". The HMAC key is the whole secret
// string, prefix included.
func Sign(secret string, t time.Time, body []byte) string {
	ts := strconv.FormatInt(t.Unix(), 10)
	return "t=" + ts + ",v1=" + hex.EncodeToString(mac(secret, ts, body))
}

func mac(secret, ts string, body []byte) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(ts))
	m.Write([]byte{'.'})
	m.Write(body)
	return m.Sum(nil)
}

// Verify checks a received X-VisiSign-Signature header against the raw request body. It rejects
// a timestamp more than tolerance away from now in either direction (replays and clock games);
// tolerance <= 0 means DefaultTolerance. The header may carry several v1 values (as during secret
// rotation); any one matching is enough. Comparison is constant-time.
func Verify(secret, header string, body []byte, tolerance time.Duration) error {
	return verifyAt(secret, header, body, tolerance, time.Now())
}

func verifyAt(secret, header string, body []byte, tolerance time.Duration, now time.Time) error {
	if strings.TrimSpace(header) == "" {
		return ErrNoSignature
	}
	if tolerance <= 0 {
		tolerance = DefaultTolerance
	}
	var ts string
	var sigs [][]byte
	for _, part := range strings.Split(header, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			return ErrBadHeader
		}
		switch k {
		case "t":
			if ts != "" {
				return ErrBadHeader
			}
			ts = v
		case "v1":
			b, err := hex.DecodeString(v)
			if err != nil || len(b) != sha256.Size {
				return ErrBadHeader
			}
			sigs = append(sigs, b)
		default:
			// Unknown schemes are ignored so new ones can be added without breaking receivers.
		}
	}
	if ts == "" || len(sigs) == 0 {
		return ErrBadHeader
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || sec <= 0 {
		return ErrBadHeader
	}
	if d := now.Sub(time.Unix(sec, 0)); d > tolerance || d < -tolerance {
		return ErrTimestamp
	}
	want := mac(secret, ts, body)
	match := 0
	for _, s := range sigs {
		match |= subtleEqual(s, want)
	}
	if match == 0 {
		return ErrSignatureMismatch
	}
	return nil
}

func subtleEqual(a, b []byte) int {
	if hmac.Equal(a, b) {
		return 1
	}
	return 0
}
