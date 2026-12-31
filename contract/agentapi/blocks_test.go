package agentapi

import (
	"net/netip"
	"testing"

	"github.com/deutschland-schild/schild/contract/netclass"
)

// ProtectedAddress judges an address without its IPv4 mapping and without a
// zone: a zoned literal names the same client as its bare form, so a protected
// range stays protected.
func TestProtectedAddressZoned(t *testing.T) {
	for _, s := range []string{
		"fe80::1%eth0", "fc00::1%x", "::1%lo", "ff02::1%eth0",
		"::ffff:10.0.0.1", "::ffff:100.64.0.9", "::ffff:192.168.1.20",
		"0.0.0.0", "10.0.0.1", "100.64.0.9", "127.0.0.1", "169.254.1.1",
		"172.16.0.1", "192.168.1.20", "224.0.0.1", "240.0.0.1",
	} {
		if !ProtectedAddress(netip.MustParseAddr(s)) {
			t.Errorf("%s: want protected", s)
		}
	}
	for _, s := range []string{"203.0.113.7", "198.51.100.55", "2001:db8:1:2::17", "::ffff:198.51.100.7"} {
		if ProtectedAddress(netip.MustParseAddr(s)) {
			t.Errorf("%s: want not protected", s)
		}
	}
}

// A zoned literal in a protected range stays protected: the zone is stripped
// before the range check, so a link-local, ULA or loopback address cannot
// slip through by naming an interface.
func TestCheckBlockZonedAddress(t *testing.T) {
	for _, addr := range []string{"fe80::1%eth0", "fc00::1%x", "::1%lo"} {
		v := CheckBlock(BlockInput{Scope: ScopeBlocksWrite, Mode: "autoblock", DurationS: 3600, Reason: "zoned",
			Target: BlockTarget{Exists: true, Address: addr, Attribution: "tcp_peer", NetClass: netclass.Residential}})
		if v.Allowed || v.Code == nil || *v.Code != CodePrivateAddress {
			t.Errorf("%s: want 409 %s, got %+v", addr, CodePrivateAddress, v)
		}
	}
	// A zone on an otherwise public address is still a zone: the parser
	// accepts it, and gateways and the fleet reject it before this check.
	v := CheckBlock(BlockInput{Scope: ScopeBlocksWrite, Mode: "autoblock", DurationS: 3600, Reason: "zoned",
		Target: BlockTarget{Exists: true, Address: "2001:db8::1%eth0", Attribution: "tcp_peer", NetClass: netclass.Residential},
		Budget: BlockBudget{WritesPerHour: 30, MaxBlocks: 500}})
	if !v.Allowed {
		t.Fatalf("public zoned address: the range check does not judge zones, got %+v", v)
	}
}
