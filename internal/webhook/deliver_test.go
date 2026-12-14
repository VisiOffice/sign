package webhook

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeResolver answers from a map and never touches the network. A host with several answer
// sets returns them in turn (the last one repeats), to simulate DNS rebinding.
type fakeResolver struct {
	mu      sync.Mutex
	answers map[string][][]netip.Addr
	calls   map[string]int
}

func newFakeResolver() *fakeResolver {
	return &fakeResolver{answers: map[string][][]netip.Addr{}, calls: map[string]int{}}
}

func (r *fakeResolver) set(host string, sets ...[]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out [][]netip.Addr
	for _, s := range sets {
		var as []netip.Addr
		for _, a := range s {
			as = append(as, netip.MustParseAddr(a))
		}
		out = append(out, as)
	}
	r.answers[host] = out
}

func (r *fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	sets, ok := r.answers[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	i := r.calls[host]
	r.calls[host]++
	if i >= len(sets) {
		i = len(sets) - 1
	}
	return sets[i], nil
}

const publicIP = "93.184.215.14"

func TestPublicAddr(t *testing.T) {
	blocked := []string{
		"0.0.0.0", "0.1.2.3", "127.0.0.1", "127.255.255.254", "10.1.2.3", "172.16.0.1", "172.31.255.255",
		"192.168.1.1", "169.254.169.254", "100.64.0.1", "100.127.255.255", "224.0.0.1", "239.255.255.250",
		"255.255.255.255", "240.0.0.1", "192.0.0.8", "198.18.0.1", "192.0.2.1",
		"::", "::1", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1", "ff0e::1", "::ffff:127.0.0.1",
		"::ffff:8.8.8.8", "::127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::1", "2001:0:4136:e378::1",
		"fec0::1", "2001:db8::1", "fe80::1%eth0",
	}
	for _, s := range blocked {
		if publicAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s allowed", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", publicIP, "100.128.0.1", "172.32.0.1", "2606:4700:4700::1111", "2a00:1450:4001::1"} {
		if !publicAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s blocked", s)
		}
	}
	if publicAddr(netip.Addr{}) {
		t.Error("zero addr allowed")
	}
}

func TestCheckURL(t *testing.T) {
	r := newFakeResolver()
	r.set("ok.test", []string{publicIP, "2606:4700:4700::1111"})
	r.set("loop.test", []string{"127.0.0.1"})
	r.set("mixed.test", []string{publicIP, "10.0.0.5"})
	r.set("meta.test", []string{"169.254.169.254"})
	r.set("cgnat.test", []string{"100.100.100.100"})
	r.set("ula.test", []string{"fd00::1"})
	r.set("mapped.test", []string{"::ffff:10.0.0.1"})
	c := NewClient(Options{Resolver: r})
	ctx := context.Background()

	ok := []string{"https://ok.test/hook", "https://ok.test:8443/x?y=1", "https://" + publicIP + "/h", "HTTPS://ok.test/"}
	for _, u := range ok {
		if err := c.CheckURL(ctx, u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	blocked := []string{
		"http://ok.test/hook", "ftp://ok.test/", "file:///etc/passwd", "ok.test/hook", "https://", "https:///x",
		"https://user:pw@ok.test/", "https://loop.test/", "https://mixed.test/", "https://meta.test/",
		"https://cgnat.test/", "https://ula.test/", "https://mapped.test/", "https://127.0.0.1/",
		"https://[::1]/", "https://[::ffff:127.0.0.1]/", "https://169.254.169.254/latest/meta-data",
		"https://0.0.0.0/", "https://[fe80::1%25eth0]/", "https://224.0.0.1/", "https://[ff02::1]/",
		"://bad",
	}
	for _, u := range blocked {
		if err := c.CheckURL(ctx, u); !errors.Is(err, ErrBlocked) {
			t.Errorf("%s: got %v, want ErrBlocked", u, err)
		}
	}
	if err := c.CheckURL(ctx, "https://nowhere.test/"); err == nil || errors.Is(err, ErrBlocked) {
		t.Errorf("unresolvable host: got %v", err)
	}
	if err := NewClient(Options{Resolver: r, AllowHTTP: true}).CheckURL(ctx, "http://ok.test/"); err != nil {
		t.Errorf("AllowHTTP: %v", err)
	}
	if err := NewClient(Options{Resolver: r, AllowHTTP: true}).CheckURL(ctx, "http://loop.test/"); !errors.Is(err, ErrBlocked) {
		t.Errorf("AllowHTTP must keep address checks: %v", err)
	}
}

func TestDialControl(t *testing.T) {
	c := NewClient(Options{})
	for _, a := range []string{"127.0.0.1:443", "[::1]:443", "10.0.0.1:80", "169.254.169.254:80", "[::ffff:127.0.0.1]:443", "bogus"} {
		if err := c.dialControl("tcp", a, nil); !errors.Is(err, ErrBlocked) {
			t.Errorf("%s: got %v", a, err)
		}
	}
	if err := c.dialControl("tcp", "8.8.8.8:443", nil); err != nil {
		t.Errorf("public: %v", err)
	}
	// The dialer itself carries the check: dialling a live loopback listener is refused.
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	if _, err := c.dialer.DialContext(context.Background(), "tcp", srv.Listener.Addr().String()); !errors.Is(err, ErrBlocked) {
		t.Fatalf("dialer reached loopback: %v", err)
	}
	if c.transport.Proxy != nil {
		t.Fatal("transport must not use a proxy")
	}
}

// testServer starts an httptest server and a client that reaches it as host "hooks.test".
// When allowLoopback is false, the client keeps production address rules.
func testServer(t *testing.T, h http.Handler, allowLoopback bool, opts Options) (*Client, *fakeResolver, string) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	r := newFakeResolver()
	r.set("hooks.test", []string{"127.0.0.1"})
	opts.Resolver = r
	opts.AllowHTTP = true
	c := NewClient(opts)
	if allowLoopback {
		c.allowAddr = func(a netip.Addr) bool { return a.IsLoopback() }
	}
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	return c, r, "http://hooks.test:" + port
}

func testEvent() Event {
	return Event{
		ID:               "evt_123",
		Type:             EventSigned,
		CreatedAt:        time.Unix(1_800_000_000, 0),
		SignatureRequest: json.RawMessage(`{"id":"sr_1"}`),
	}
}

func TestDeliverSuccess(t *testing.T) {
	secret, _ := NewSecret()
	var got struct {
		sync.Mutex
		h    http.Header
		body []byte
	}
	c, _, base := testServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.Lock()
		got.h, got.body = r.Header.Clone(), b
		got.Unlock()
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if err := Verify(secret, r.Header.Get(HeaderSignature), b, 0); err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, "thanks")
	}), true, Options{})

	res := c.Deliver(context.Background(), Endpoint{URL: base + "/hook", Secret: secret}, "dlv_1", testEvent())
	if res.Err != nil || !res.OK() || res.StatusCode != 200 || string(res.Body) != "thanks" || res.BodyTruncated {
		t.Fatalf("result %+v", res)
	}
	if res.Duration <= 0 {
		t.Fatal("no duration")
	}
	got.Lock()
	defer got.Unlock()
	for k, v := range map[string]string{
		"User-Agent": "VisiSign-Webhooks/1.0", HeaderEvent: "signature_request.signed",
		HeaderDelivery: "dlv_1", "Content-Type": "application/json",
	} {
		if got.h.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, got.h.Get(k), v)
		}
	}
	want, _ := Payload(testEvent())
	if string(got.body) != string(want) {
		t.Errorf("body %s", got.body)
	}
}

func TestDeliverRefusesLoopbackViaDNS(t *testing.T) {
	var hits atomic.Int32
	c, _, base := testServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }), false, Options{})
	res := c.Deliver(context.Background(), Endpoint{URL: base + "/hook", Secret: "whsec_x"}, "dlv_1", testEvent())
	if !errors.Is(res.Err, ErrBlocked) || res.StatusCode != 0 {
		t.Fatalf("got %+v", res)
	}
	if hits.Load() != 0 {
		t.Fatal("request reached the server")
	}
}

func TestDeliverRefusesDNSRebinding(t *testing.T) {
	var hits atomic.Int32
	c, r, base := testServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }), false, Options{})
	// First answer (the up-front check) is public; the answer at dial time is loopback.
	r.set("hooks.test", []string{publicIP}, []string{"127.0.0.1"})
	res := c.Deliver(context.Background(), Endpoint{URL: base + "/hook", Secret: "whsec_x"}, "dlv_1", testEvent())
	if !errors.Is(res.Err, ErrBlocked) {
		t.Fatalf("got %+v", res)
	}
	if hits.Load() != 0 {
		t.Fatal("request reached the server")
	}
	if r.calls["hooks.test"] < 2 {
		t.Fatal("dial did not resolve again")
	}
}

func TestDeliverRequiresHTTPS(t *testing.T) {
	c := NewClient(Options{Resolver: newFakeResolver()})
	res := c.Deliver(context.Background(), Endpoint{URL: "http://hooks.test/", Secret: "whsec_x"}, "dlv_1", testEvent())
	if !errors.Is(res.Err, ErrBlocked) {
		t.Fatalf("got %v", res.Err)
	}
}

func TestDeliverDoesNotFollowRedirects(t *testing.T) {
	var targetHits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/target", func(http.ResponseWriter, *http.Request) { targetHits.Add(1) })
	mux.HandleFunc("/hook", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/target", http.StatusTemporaryRedirect)
	})
	c, _, base := testServer(t, mux, true, Options{})
	res := c.Deliver(context.Background(), Endpoint{URL: base + "/hook", Secret: "whsec_x"}, "dlv_1", testEvent())
	if res.StatusCode != http.StatusTemporaryRedirect || res.Err == nil {
		t.Fatalf("got %+v", res)
	}
	if targetHits.Load() != 0 {
		t.Fatal("redirect was followed")
	}
}

func TestDeliverBodyCap(t *testing.T) {
	for _, n := range []int{0, 10, MaxResponseBody, MaxResponseBody + 1, 1 << 20} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			c, _, base := testServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(strings.Repeat("a", n)))
			}), true, Options{})
			res := c.Deliver(context.Background(), Endpoint{URL: base + "/", Secret: "whsec_x"}, "dlv_1", testEvent())
			if res.Err != nil {
				t.Fatal(res.Err)
			}
			wantLen, wantTrunc := n, false
			if n > MaxResponseBody {
				wantLen, wantTrunc = MaxResponseBody, true
			}
			if len(res.Body) != wantLen || res.BodyTruncated != wantTrunc {
				t.Fatalf("len %d truncated %v", len(res.Body), res.BodyTruncated)
			}
		})
	}
}

func TestDeliverFailureStatusAndRedaction(t *testing.T) {
	c, _, base := testServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}), true, Options{})
	secret := "whsec_" + strings.Repeat("ef", 32)
	res := c.Deliver(context.Background(), Endpoint{URL: base + "/hook?token=customer-secret", Secret: secret}, "dlv_1", testEvent())
	if res.StatusCode != 500 || res.Err == nil || !strings.Contains(string(res.Body), "boom") {
		t.Fatalf("got %+v", res)
	}
	msg := res.Err.Error()
	if strings.Contains(msg, "customer-secret") || strings.Contains(msg, secret) {
		t.Fatalf("error leaks a secret: %s", msg)
	}

	// A connection failure must not leak the query either.
	r := newFakeResolver()
	r.set("hooks.test", []string{"127.0.0.1"})
	c2 := NewClient(Options{Resolver: r, AllowHTTP: true})
	c2.allowAddr = func(a netip.Addr) bool { return a.IsLoopback() }
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	_, port, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	res = c2.Deliver(context.Background(), Endpoint{URL: "http://hooks.test:" + port + "/?token=customer-secret", Secret: secret}, "dlv_1", testEvent())
	if res.Err == nil || strings.Contains(res.Err.Error(), "customer-secret") {
		t.Fatalf("got %v", res.Err)
	}
}

func TestDeliverTimeout(t *testing.T) {
	release := make(chan struct{})
	c, _, base := testServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		<-release
	}), true, Options{Timeout: 100 * time.Millisecond})
	defer close(release)
	res := c.Deliver(context.Background(), Endpoint{URL: base + "/", Secret: "whsec_x"}, "dlv_1", testEvent())
	if res.Err == nil || res.StatusCode != 0 {
		t.Fatalf("got %+v", res)
	}
	if res.Duration > 5*time.Second {
		t.Fatalf("took %v", res.Duration)
	}
}

func TestDeliverRejectsBadInput(t *testing.T) {
	c := NewClient(Options{Resolver: newFakeResolver()})
	ep := Endpoint{URL: "https://hooks.test/", Secret: "whsec_x"}
	cases := []struct {
		ep Endpoint
		id string
		ev Event
	}{
		{Endpoint{URL: ep.URL}, "dlv_1", testEvent()},
		{ep, "", testEvent()},
		{ep, "dlv_1", Event{ID: "e", Type: "nope", SignatureRequest: json.RawMessage(`{}`)}},
	}
	for i, tc := range cases {
		if res := c.Deliver(context.Background(), tc.ep, tc.id, tc.ev); res.Err == nil {
			t.Errorf("case %d: want error", i)
		}
	}
}

func TestDeliverTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.ServerName != "example.com" {
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	r := newFakeResolver()
	r.set("example.com", []string{"127.0.0.1"}) // httptest's certificate covers example.com
	c := NewClient(Options{Resolver: r})
	c.allowAddr = func(a netip.Addr) bool { return a.IsLoopback() }
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	c.transport.TLSClientConfig.RootCAs = pool
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	res := c.Deliver(context.Background(), Endpoint{URL: "https://example.com:" + port + "/hook", Secret: "whsec_x"}, "dlv_1", testEvent())
	if res.Err != nil || res.StatusCode != 200 {
		t.Fatalf("got %+v", res)
	}

	// Without the test CA the certificate is rejected: verification is on.
	c2 := NewClient(Options{Resolver: r})
	c2.allowAddr = c.allowAddr
	res = c2.Deliver(context.Background(), Endpoint{URL: "https://example.com:" + port + "/hook", Secret: "whsec_x"}, "dlv_1", testEvent())
	if res.Err == nil {
		t.Fatal("untrusted certificate accepted")
	}
}
