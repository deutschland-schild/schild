package agentapi

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestTokens(t *testing.T) {
	a, b := NewToken(), NewToken()
	if !ValidToken(a) || a == b || len(HashToken(a)) != 64 || !strings.HasPrefix(TokenID(a), "tok_") || len(TokenID(a)) != 16 {
		t.Fatal(a, TokenID(a))
	}
	for _, bad := range []string{"", "sat1_", "sat0_" + a[5:], a + "x", "Bearer " + a} {
		if ValidToken(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	if d, err := ParseTTL("90d"); err != nil || d != 90*24*time.Hour {
		t.Fatal(d, err)
	}
	for _, bad := range []string{"0d", "366d", "never", "90", "12h", "-1d"} {
		if _, err := ParseTTL(bad); err == nil {
			t.Errorf("ttl %q accepted", bad)
		}
	}
	if !ValidScope(ScopeAgentRead) || !ValidScope(ScopeExportRead) || !ValidScope(ScopeBlocksWrite) || ValidScope("admin") || ValidScope("agent:write") {
		t.Fatal("scopes")
	}
	// Each write scope has its own operations; reading stays with every
	// scope but export:read; only write scopes need a label.
	if !AllowsWrite(ScopeBlocksWrite, OpCreateBlock) || !AllowsWrite(ScopeBlocksWrite, OpLiftBlock) || AllowsWrite(ScopeBlocksWrite, OpUpdateRuleRepository) ||
		AllowsWrite(ScopeRulesWrite, OpCreateBlock) || AllowsWrite(ScopeAgentRead, OpCreateBlock) || AllowsWrite(ScopeExportRead, OpLiftBlock) {
		t.Fatal("write scopes")
	}
	// D89: rules:write tunes; approving is gone, rules:approve with it.
	if !AllowsWrite(ScopeRulesWrite, OpUpdateRule) || AllowsWrite(ScopeRulesWrite, "approveAgentRule") || AllowsWrite("rules:approve", OpUpdateRule) || ValidScope("rules:approve") {
		t.Fatal("rule scopes")
	}
	if !CanRead(ScopeAgentRead) || !CanRead(ScopeBlocksWrite) || !CanRead(ScopeRulesWrite) || CanRead("rules:approve") || CanRead(ScopeExportRead) {
		t.Fatal("read scopes")
	}
	if !NeedsLabel(ScopeBlocksWrite) || !NeedsLabel(ScopeRulesWrite) || NeedsLabel(ScopeAgentRead) || NeedsLabel(ScopeExportRead) {
		t.Fatal("labels")
	}
	for _, sc := range Scopes {
		if !ValidScope(sc) || ScopeHelp[sc] == "" {
			t.Errorf("%s in Scopes but not valid or without help", sc)
		}
	}
	if len(ScopeHelp) != len(Scopes) {
		t.Error("ScopeHelp names a scope Scopes does not have")
	}
	for _, sc := range WriteOperations {
		if !slices.Contains(Scopes, sc) {
			t.Errorf("%s of a write not in Scopes", sc)
		}
	}
}

func TestPseudonyms(t *testing.T) {
	k1, k2 := []byte("0123456789abcdef0123456789abcdef"), []byte("fedcba9876543210fedcba9876543210")
	a := netip.MustParseAddr("203.0.113.42")
	if ClientPseudonym(k1, a) != ClientPseudonym(k1, a) || ClientPseudonym(k1, a) == ClientPseudonym(k2, a) || ClientPseudonym(k1, a) == ClientPseudonym(k1, netip.MustParseAddr("203.0.113.43")) {
		t.Fatal("keyed pseudonym")
	}
	if ClientPseudonym(k1, a) != ClientPseudonym(k1, netip.MustParseAddr("::ffff:203.0.113.42")) {
		t.Fatal("mapped IPv4")
	}
	// IPv6: one /64 is one client key (behaviour engine), the next /64 another.
	if ClientPseudonym(k1, netip.MustParseAddr("2001:db8:1:2::17")) != ClientPseudonym(k1, netip.MustParseAddr("2001:db8:1:2:ffff::1")) ||
		ClientPseudonym(k1, netip.MustParseAddr("2001:db8:1:2::17")) == ClientPseudonym(k1, netip.MustParseAddr("2001:db8:1:3::17")) {
		t.Fatal("IPv6 /64")
	}
	if !strings.HasPrefix(ClientPseudonym(k1, a), "p1-") || len(ClientPseudonym(k1, a)) != 19 || strings.Contains(ClientPseudonym(k1, a), "203") {
		t.Fatal(ClientPseudonym(k1, a))
	}
	if ClientNet(a) != "203.0.113.0/24" || ClientNet(netip.MustParseAddr("2001:db8:1:2::17")) != "2001:db8:1::/48" {
		t.Fatal(ClientNet(a), ClientNet(netip.MustParseAddr("2001:db8:1:2::17")))
	}
	// v0.5: visitor keys of the request ring are re-keyed in their own domain.
	v := "v1-3a9f0c51d2e47b86"
	vp := VisitorPseudonym(k1, v)
	if vp != VisitorPseudonym(k1, v) || vp == VisitorPseudonym(k2, v) || vp == VisitorPseudonym(k1, "v1-3a9f0c51d2e47b87") ||
		!regexp.MustCompile(`^p1-[0-9a-f]{16}$`).MatchString(vp) || strings.Contains(vp, "3a9f0c51") {
		t.Fatal(vp)
	}
}

func TestSanitize(t *testing.T) {
	for in, want := range map[string]string{
		"/wp-login.php":           "/wp-login.php",
		"a\nb\x00c\x7fd":          "a�b�c�d",
		"x\u202eevil\u2066":       "x\ufffdevil\ufffd",
		"line\u2028sep":           "line\ufffdsep",
		string([]byte{0xff, 'a'}): "�a",
	} {
		if got := Sanitize(in, 512); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	long := strings.Repeat("ä", 400)
	got := Sanitize(long, MaxUserAgent)
	if len(got) > MaxUserAgent || !utf8.ValidString(got) || !strings.HasSuffix(got, "…") {
		t.Fatalf("cut: %d %q", len(got), got[len(got)-8:])
	}
}
