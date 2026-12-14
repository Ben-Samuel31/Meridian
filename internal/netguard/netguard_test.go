package netguard

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestBlockedOutboundAddresses(t *testing.T) {
	for _, value := range []string{"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "::1", "fe80::1", "224.0.0.1", "0.0.0.0", "::ffff:127.0.0.1"} {
		if !IsBlockedIP(net.ParseIP(value)) {
			t.Fatalf("expected %s to be blocked", value)
		}
	}
	for _, value := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if IsBlockedIP(net.ParseIP(value)) {
			t.Fatalf("expected %s to be allowed", value)
		}
	}
	if !IsBlockedIP(nil) {
		t.Fatal("an unparseable address must be blocked")
	}
}

func TestValidateURLRejectsUnsafeTargets(t *testing.T) {
	for _, raw := range []string{"ftp://example.com", "http://", "http://127.0.0.1:8080", "http://localhost/admin", "http://[::1]/"} {
		u, _ := url.Parse(raw)
		if ValidateURL(u) == nil {
			t.Fatalf("expected %q to be rejected", raw)
		}
	}
	if ValidateURL(nil) == nil {
		t.Fatal("nil URL must be rejected")
	}
}

func TestGuardedClientRefusesInternalAddresses(t *testing.T) {
	reached := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer srv.Close()
	client := NewHTTPClient()
	// srv listens on 127.0.0.1; "localhost" checks the resolve-at-dial path.
	for _, target := range []string{srv.URL, strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)} {
		resp, err := client.Get(target)
		if err == nil {
			resp.Body.Close()
			t.Fatalf("GET %s must be refused", target)
		}
		if !strings.Contains(err.Error(), "blocked addresses") {
			t.Fatalf("GET %s: unexpected error %v", target, err)
		}
	}
	if reached {
		t.Fatal("the internal server must never receive a request")
	}
}

func TestGuardedClientRechecksRedirects(t *testing.T) {
	client := NewHTTPClient()
	for _, raw := range []string{"http://169.254.169.254/latest/meta-data", "file:///etc/passwd"} {
		req, _ := http.NewRequest(http.MethodGet, raw, nil)
		if client.CheckRedirect(req, nil) == nil {
			t.Fatalf("redirect to %s must be refused", raw)
		}
	}
	req, _ := http.NewRequest(http.MethodGet, "https://93.184.215.14/next", nil)
	if err := client.CheckRedirect(req, nil); err != nil {
		t.Fatalf("redirect to a public address: %v", err)
	}
}

func TestDialContextErrors(t *testing.T) {
	if _, err := DialContext(context.Background(), "tcp", "no-port"); err == nil {
		t.Fatal("an address without a port must fail")
	}
	if _, err := DialContext(context.Background(), "tcp", "host.invalid:80"); err == nil {
		t.Fatal("an unresolvable host must fail")
	}
	if _, err := DialContext(context.Background(), "tcp", "[::1]:80"); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("IPv6 loopback must be blocked: %v", err)
	}
}

func TestValidateURLAllowsPublicAddresses(t *testing.T) {
	for _, raw := range []string{"http://93.184.215.14", "https://[2606:4700:4700::1111]/path"} {
		u, _ := url.Parse(raw)
		if err := ValidateURL(u); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
	}
	u, _ := url.Parse("https://host.invalid/")
	if err := ValidateURL(u); err == nil || !strings.Contains(err.Error(), "DNS lookup failed") {
		t.Fatalf("unresolvable host: %v", err)
	}
}
