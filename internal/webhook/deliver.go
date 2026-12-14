package webhook

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

// DefaultTimeout bounds one delivery attempt, from dial to the end of reading the response.
const DefaultTimeout = 10 * time.Second

// MaxResponseBody is how much of a response body Deliver reads and returns.
const MaxResponseBody = 64 << 10

// Options configure a Client. The zero value is the production setting.
type Options struct {
	// AllowHTTP permits plain http:// endpoints. For tests and local development only; address
	// checks still apply.
	AllowHTTP bool
	// Resolver looks up endpoint hosts. Nil means net.DefaultResolver.
	Resolver Resolver
	// Timeout bounds each attempt. Zero means DefaultTimeout.
	Timeout time.Duration
}

// Endpoint is where a delivery goes and the secret it is signed with.
type Endpoint struct {
	URL    string
	Secret string
}

// Result is the outcome of one delivery attempt. Err is nil exactly when the endpoint answered
// with a 2xx status. Err never contains the secret or the URL's query string.
type Result struct {
	StatusCode    int           // 0 if no response was received
	Duration      time.Duration // time from the start of the attempt to the end of reading
	Body          []byte        // first MaxResponseBody bytes of the response body
	BodyTruncated bool          // the response body was longer than MaxResponseBody
	Err           error
}

// OK reports whether the attempt succeeded.
func (r Result) OK() bool { return r.Err == nil }

// Client delivers webhooks. It is safe for concurrent use.
type Client struct {
	allowHTTP bool
	resolver  Resolver
	timeout   time.Duration
	dialer    *net.Dialer
	transport *http.Transport
	http      *http.Client
	now       func() time.Time

	// allowAddr, if set, permits addresses publicAddr would refuse. Tests only.
	allowAddr func(netip.Addr) bool
}

// NewClient returns a Client with the given options.
func NewClient(opts Options) *Client {
	c := &Client{
		allowHTTP: opts.AllowHTTP,
		resolver:  opts.Resolver,
		timeout:   opts.Timeout,
		now:       time.Now,
	}
	if c.resolver == nil {
		c.resolver = net.DefaultResolver
	}
	if c.timeout <= 0 {
		c.timeout = DefaultTimeout
	}
	c.dialer = &net.Dialer{Timeout: c.timeout, Control: c.dialControl}
	c.transport = &http.Transport{
		Proxy:                 nil, // never use HTTP(S)_PROXY: a proxy would bypass the address checks
		DialContext:           c.dialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   c.timeout,
		ResponseHeaderTimeout: c.timeout,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       90 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	c.http = &http.Client{
		Transport: c.transport,
		Timeout:   c.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // never follow redirects; a 3xx is a failure
		},
	}
	return c
}

// Deliver makes one signed attempt to send ev to ep, with deliveryID in X-VisiSign-Delivery. It
// never retries; the caller schedules retries with RetryDelay.
func (c *Client) Deliver(ctx context.Context, ep Endpoint, deliveryID string, ev Event) Result {
	start := c.now()
	res := c.deliver(ctx, ep, deliveryID, ev, start)
	res.Duration = c.now().Sub(start)
	return res
}

func (c *Client) deliver(ctx context.Context, ep Endpoint, deliveryID string, ev Event, start time.Time) Result {
	if ep.Secret == "" {
		return Result{Err: errors.New("delivering webhook: endpoint has no secret")}
	}
	if deliveryID == "" {
		return Result{Err: errors.New("delivering webhook: delivery id is empty")}
	}
	body, err := Payload(ev)
	if err != nil {
		return Result{Err: err}
	}
	u, err := parseURL(ep.URL, c.allowHTTP)
	if err != nil {
		return Result{Err: err}
	}
	// Check up front for a clear error; dialContext checks again at connect time.
	if _, err := c.resolve(ctx, u.Hostname()); err != nil {
		return Result{Err: err}
	}

	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return Result{Err: fmt.Errorf("delivering webhook to %s: building request", redactURL(u))}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set(HeaderEvent, string(ev.Type))
	req.Header.Set(HeaderDelivery, deliveryID)
	req.Header.Set(HeaderSignature, Sign(ep.Secret, start, body))

	resp, err := c.http.Do(req)
	if err != nil {
		return Result{Err: fmt.Errorf("delivering webhook to %s: %w", redactURL(u), unwrapURLError(err))}
	}
	defer resp.Body.Close()

	res := Result{StatusCode: resp.StatusCode}
	// The body is informational only: a read error after a 2xx status does not undo the success,
	// because the receiver has already accepted the event.
	data, _ := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBody+1))
	if len(data) > MaxResponseBody {
		data, res.BodyTruncated = data[:MaxResponseBody], true
	}
	res.Body = data
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		res.Err = fmt.Errorf("delivering webhook to %s: status %d", redactURL(u), resp.StatusCode)
	}
	return res
}

// unwrapURLError strips *url.Error, whose message repeats the full URL (query included).
func unwrapURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}
