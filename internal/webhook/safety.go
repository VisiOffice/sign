package webhook

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
)

// ErrBlocked is returned (wrapped) when an endpoint URL or the address it resolves to is not
// allowed: wrong scheme, credentials in the URL, or a non-public address.
var ErrBlocked = errors.New("webhook: endpoint not allowed")

// Resolver looks up host addresses. *net.Resolver satisfies it; tests use a fake.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// blockedPrefixes are address ranges a webhook may never reach: everything that is not globally
// routable unicast, plus IPv6 ranges that embed or translate to IPv4 addresses.
var blockedPrefixes = func() []netip.Prefix {
	var ps []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8",       // "this network", includes unspecified 0.0.0.0
		"10.0.0.0/8",      // private
		"100.64.0.0/10",   // CGNAT shared address space
		"127.0.0.0/8",     // loopback
		"169.254.0.0/16",  // link-local (includes cloud metadata 169.254.169.254)
		"172.16.0.0/12",   // private
		"192.0.0.0/24",    // IETF protocol assignments
		"192.0.2.0/24",    // documentation
		"192.88.99.0/24",  // 6to4 relay anycast
		"192.168.0.0/16",  // private
		"198.18.0.0/15",   // benchmarking
		"198.51.100.0/24", // documentation
		"203.0.113.0/24",  // documentation
		"224.0.0.0/4",     // multicast
		"240.0.0.0/4",     // reserved, includes broadcast 255.255.255.255
		"::/128",          // unspecified
		"::1/128",         // loopback
		"::/96",           // IPv4-compatible (deprecated)
		"::ffff:0:0/96",   // IPv4-mapped
		"64:ff9b::/96",    // NAT64
		"64:ff9b:1::/48",  // local-use NAT64
		"100::/64",        // discard-only
		"2001::/32",       // Teredo
		"2001:db8::/32",   // documentation
		"2002::/16",       // 6to4
		"fc00::/7",        // unique local (ULA)
		"fe80::/10",       // link-local
		"fec0::/10",       // site-local (deprecated)
		"ff00::/8",        // multicast
	} {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	return ps
}()

// publicAddr reports whether a is a public unicast address a webhook may connect to.
func publicAddr(a netip.Addr) bool {
	if !a.IsValid() || a.Zone() != "" {
		return false
	}
	if a.Is4In6() {
		return false // refuse mapped addresses outright rather than unmapping them
	}
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// parseURL checks the parts of an endpoint URL that need no lookup.
func parseURL(raw string, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: unparseable URL", ErrBlocked)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !allowHTTP {
			return nil, fmt.Errorf("%w: scheme must be https", ErrBlocked)
		}
	default:
		return nil, fmt.Errorf("%w: scheme must be https", ErrBlocked)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: URL must not contain credentials", ErrBlocked)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("%w: URL has no host", ErrBlocked)
	}
	return u, nil
}

// redactURL returns scheme://host/path, dropping any query or fragment, which may hold the
// customer's own tokens and must not reach logs or stored errors.
func redactURL(u *url.URL) string {
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}

// resolve returns the addresses for host, refusing the whole host if any address is not public
// (so a name cannot mix a public and a private answer).
func (c *Client) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		if !c.allowed(a) {
			return nil, fmt.Errorf("%w: address %s is not public", ErrBlocked, a)
		}
		return []netip.Addr{a}, nil
	}
	addrs, err := c.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("resolving %s: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("resolving %s: no addresses", host)
	}
	for _, a := range addrs {
		if !c.allowed(a) {
			return nil, fmt.Errorf("%w: %s resolves to %s, which is not public", ErrBlocked, host, a)
		}
	}
	return addrs, nil
}

func (c *Client) allowed(a netip.Addr) bool {
	if c.allowAddr != nil && c.allowAddr(a) {
		return true
	}
	return publicAddr(a)
}

// dialControl runs after the socket is created and before it connects: the last check on the
// address actually dialled, whatever resolved it.
func (c *Client) dialControl(network, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: cannot parse dial address", ErrBlocked)
	}
	if !c.allowed(ap.Addr()) {
		return fmt.Errorf("%w: address %s is not public", ErrBlocked, ap.Addr())
	}
	return nil
}

// dialContext resolves addr itself, checks every answer, then dials the checked IPs only. The
// dialer's Control re-checks each one, so a second DNS answer (rebinding) can never be used.
func (c *Client) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("dialing webhook endpoint: %w", err)
	}
	addrs, err := c.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, a := range addrs {
		conn, err := c.dialer.DialContext(ctx, network, net.JoinHostPort(a.String(), port))
		if err == nil {
			return conn, nil
		}
		if errors.Is(err, ErrBlocked) {
			return nil, err
		}
		errs = append(errs, err)
	}
	return nil, fmt.Errorf("dialing webhook endpoint: %w", errors.Join(errs...))
}

// CheckURL reports whether raw is an allowed endpoint: https (http only with AllowHTTP), no
// credentials, and a host whose every address is public. Use it when an endpoint is created or
// changed; Deliver checks again on every attempt and at dial time.
func (c *Client) CheckURL(ctx context.Context, raw string) error {
	u, err := parseURL(raw, c.allowHTTP)
	if err != nil {
		return err
	}
	_, err = c.resolve(ctx, u.Hostname())
	return err
}
