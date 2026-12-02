package dialaddr

import (
	"net/netip"
	"testing"
)

func TestAuthorizedAcceptsUnicastAddresses(t *testing.T) {
	for _, s := range []string{"10.0.0.5", "127.0.0.1", "2001:db8::1", "::1"} {
		a := Authorized(netip.MustParseAddr(s))
		if !a.Valid() || a.String() != s {
			t.Fatalf("Authorized(%s): valid=%v string=%q", s, a.Valid(), a.String())
		}
	}
}

func TestAuthorizedUnmapsIPv4(t *testing.T) {
	a := Authorized(netip.MustParseAddr("::ffff:10.0.0.5"))
	if a.String() != "10.0.0.5" || !a.IP().Is4() {
		t.Fatalf("mapped IPv4 not normalised: %q is4=%v", a.String(), a.IP().Is4())
	}
}

func TestAuthorizedRejectsNonDialableAddresses(t *testing.T) {
	for _, s := range []string{"0.0.0.0", "::", "224.0.0.1", "ff02::1", "fe80::1%eth0"} {
		var ip netip.Addr
		if s == "fe80::1%eth0" {
			ip = netip.MustParseAddr("fe80::1").WithZone("eth0")
		} else {
			ip = netip.MustParseAddr(s)
		}
		if a := Authorized(ip); a.Valid() || a.String() != "" {
			t.Fatalf("Authorized(%s) should be the zero Addr, got %q", s, a.String())
		}
	}
	if a := Authorized(netip.Addr{}); a.Valid() {
		t.Fatal("Authorized(invalid netip.Addr) should be the zero Addr")
	}
}

func TestZeroValueIsInvalid(t *testing.T) {
	var a Addr
	if a.Valid() || a.IP().IsValid() || a.String() != "" {
		t.Fatalf("zero Addr must be invalid: valid=%v string=%q", a.Valid(), a.String())
	}
}
