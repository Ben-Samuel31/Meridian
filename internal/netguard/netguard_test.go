package netguard

import (
	"net"
	"net/url"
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
