package httpx

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestTrustedProxiesResolve(t *testing.T) {
	trusted, err := ParseTrustedProxies([]string{"10.0.0.0/8", " 192.0.2.10 ", "2001:db8::/32", ""})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		remote string
		xff    []string
		want   string
	}{
		{"no proxy", "203.0.113.5:1234", nil, "203.0.113.5"},
		{"untrusted peer ignores header", "203.0.113.5:1234", []string{"198.51.100.1"}, "203.0.113.5"},
		{"trusted peer", "10.0.0.1:1234", []string{"198.51.100.1"}, "198.51.100.1"},
		{"single trusted ip", "192.0.2.10:1234", []string{"198.51.100.1"}, "198.51.100.1"},
		{"rightmost untrusted wins", "10.0.0.1:1234", []string{"6.6.6.6, 198.51.100.1, 10.0.0.2"}, "198.51.100.1"},
		{"several headers", "10.0.0.1:1234", []string{"6.6.6.6", "198.51.100.1"}, "198.51.100.1"},
		{"all trusted", "10.0.0.1:1234", []string{"10.0.0.3, 10.0.0.2"}, "10.0.0.3"},
		{"garbage stops the walk", "10.0.0.1:1234", []string{"198.51.100.1, not-an-ip"}, "10.0.0.1"},
		{"trusted peer, no header", "10.0.0.1:1234", nil, "10.0.0.1"},
		{"ipv6 proxy", "[2001:db8::1]:443", []string{"198.51.100.7"}, "198.51.100.7"},
		{"mapped ipv4 peer", "[::ffff:10.0.0.1]:443", []string{"198.51.100.8"}, "198.51.100.8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tt.remote
			for _, v := range tt.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			if got := trusted.Resolve(r).String(); got != tt.want {
				t.Fatalf("Resolve = %s, want %s", got, tt.want)
			}
		})
	}

	var none TrustedProxies
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.1:1"
	r.Header.Set("X-Forwarded-For", "198.51.100.1")
	if got := none.Resolve(r).String(); got != "10.0.0.1" {
		t.Fatalf("zero value trusted the header: %s", got)
	}
}

func TestParseTrustedProxiesRejectsNames(t *testing.T) {
	if _, err := ParseTrustedProxies([]string{"proxy.internal"}); err == nil {
		t.Fatal("host name accepted")
	}
}

func TestClientIP(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "203.0.113.5:99"
	if got := ClientIP(r); got != "203.0.113.5" {
		t.Fatalf("without middleware ClientIP = %q", got)
	}
	r = r.WithContext(WithClientIP(r.Context(), netip.MustParseAddr("198.51.100.1")))
	if got := ClientIP(r); got != "198.51.100.1" {
		t.Fatalf("ClientIP = %q", got)
	}
}
