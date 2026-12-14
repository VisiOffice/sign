package webhook

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestNewSecret(t *testing.T) {
	a, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewSecret()
	if !strings.HasPrefix(a, "whsec_") || len(a) != len("whsec_")+64 {
		t.Fatalf("bad secret shape: len %d", len(a))
	}
	if a == b {
		t.Fatal("two secrets are equal")
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	secret, _ := NewSecret()
	body := []byte(`{"event":{"id":"evt_1"}}`)
	now := time.Unix(1_800_000_000, 0)
	h := Sign(secret, now, body)
	if !strings.HasPrefix(h, "t=1800000000,v1=") {
		t.Fatalf("header %q", h)
	}
	if err := verifyAt(secret, h, body, 0, now.Add(time.Minute)); err != nil {
		t.Fatalf("verify: %v", err)
	}
	// Spaces and an extra, unknown scheme are tolerated; a second v1 (rotation) may match.
	other, _ := NewSecret()
	rot := Sign(other, now, body) + ", v1=" + strings.SplitN(h, "v1=", 2)[1] + ",v0=zz"
	if err := verifyAt(secret, rot, body, 0, now); err != nil {
		t.Fatalf("verify rotated header: %v", err)
	}
	if err := Verify(secret, Sign(secret, time.Now(), body), body, time.Minute); err != nil {
		t.Fatalf("Verify with real clock: %v", err)
	}
}

func TestVerifyRejects(t *testing.T) {
	secret := "whsec_" + strings.Repeat("ab", 32)
	body := []byte(`{"a":1}`)
	now := time.Unix(1_800_000_000, 0)
	good := Sign(secret, now, body)
	tests := []struct {
		name   string
		secret string
		header string
		body   []byte
		now    time.Time
		want   error
	}{
		{"empty header", secret, "", body, now, ErrNoSignature},
		{"tampered body", secret, good, []byte(`{"a":2}`), now, ErrSignatureMismatch},
		{"wrong secret", "whsec_" + strings.Repeat("cd", 32), good, body, now, ErrSignatureMismatch},
		{"replay too old", secret, good, body, now.Add(6 * time.Minute), ErrTimestamp},
		{"from the future", secret, good, body, now.Add(-6 * time.Minute), ErrTimestamp},
		{"timestamp swapped", secret, strings.Replace(good, "t=1800000000", "t=1800000001", 1), body, now, ErrSignatureMismatch},
		{"no v1", secret, "t=1800000000", body, now, ErrBadHeader},
		{"no t", secret, "v1=" + strings.Repeat("00", 32), body, now, ErrBadHeader},
		{"two t", secret, "t=1,t=2,v1=" + strings.Repeat("00", 32), body, now, ErrBadHeader},
		{"bad hex", secret, "t=1800000000,v1=xyz", body, now, ErrBadHeader},
		{"short sig", secret, "t=1800000000,v1=abcd", body, now, ErrBadHeader},
		{"bad t", secret, "t=abc,v1=" + strings.Repeat("00", 32), body, now, ErrBadHeader},
		{"no equals", secret, "garbage", body, now, ErrBadHeader},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := verifyAt(tt.secret, tt.header, tt.body, 5*time.Minute, tt.now)
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			if err != nil && strings.Contains(err.Error(), tt.secret) {
				t.Fatal("error contains the secret")
			}
		})
	}
}
