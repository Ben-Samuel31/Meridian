// Package netguard is Meridian's outbound-request (SSRF) protection.
//
// Probes, workflows, alert webhooks and OIDC calls all reach URLs that users
// configure. Every such request must go through NewHTTPClient, and every
// user-supplied URL must pass ValidateURL before it is stored or used, so the
// API cannot be turned against loopback, private, link-local or multicast
// addresses (for example a cloud metadata endpoint).
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

// NewHTTPClient returns an HTTP client that refuses to connect to blocked
// addresses, re-checks every redirect, and times out after 30 seconds.
func NewHTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = DialContext
	return &http.Client{Timeout: 30 * time.Second, Transport: transport, CheckRedirect: func(req *http.Request, _ []*http.Request) error { return ValidateURL(req.URL) }}
}

// DialContext resolves address and connects to the first resolved IP that is
// not blocked. Resolving at dial time defeats DNS-rebinding between the
// validation check and the connection.
func DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{}
	for _, ip := range ips {
		if !IsBlockedIP(ip) {
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
	}
	return nil, errors.New("destination resolves only to blocked addresses")
}

// ValidateURL accepts only absolute http(s) URLs whose host resolves solely to
// allowed addresses.
func ValidateURL(u *url.URL) error {
	if u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return errors.New("only absolute http(s) URLs are allowed")
	}
	ips, err := net.LookupIP(u.Hostname())
	if err != nil {
		return fmt.Errorf("DNS lookup failed: %w", err)
	}
	for _, ip := range ips {
		if IsBlockedIP(ip) {
			return fmt.Errorf("%s resolves to a blocked address", u.Hostname())
		}
	}
	return nil
}

// IsBlockedIP reports whether ip is loopback, private, link-local, multicast,
// unspecified, or unparseable.
func IsBlockedIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() || addr.Is6() && addr.IsInterfaceLocalMulticast()
}
