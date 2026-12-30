package config

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/allow"
)

func check(t *testing.T, text string) (AllowlistConfig, error) {
	t.Helper()
	var a AllowlistConfig
	if err := json.Unmarshal([]byte(text), &a); err != nil {
		t.Fatal(err)
	}
	return a, a.Check()
}

func TestValid(t *testing.T) {
	a, err := check(t, `{"entries": [
		{"address": "203.0.113.42", "label": "Office", "level": "no_block", "expires": "never"},
		{"address": "198.51.100.0/24", "label": "Agency", "level": "no_block", "expires": "2026-11-30T00:00:00Z"},
		{"address": "home.example.net", "label": "Home office", "level": "bypass_waf", "quiet": true, "expires": "2026-11-02T00:00:00Z"},
		{"address": "2001:db8::1", "label": "Admin IPv6", "level": "no_block", "expires": "never"}]}`)
	if err != nil || len(a.Entries) != 4 || a.Entries[2].Address != "home.example.net" || a.Entries[2].Level != allow.BypassWAF || !a.Entries[2].Quiet {
		t.Errorf("%v, %+v", err, a)
	}
	if a, err := check(t, `{}`); err != nil || len(a.Entries) != 0 {
		t.Errorf("without settings: %v, %+v", err, a)
	}
}

// The limits, and the key in the error.
func TestRefused(t *testing.T) {
	const rest = `, "label": "x", "level": "no_block", "expires": "never"}`
	for _, c := range []struct{ name, entry, key string }{
		{"no address", `{"label": "x", "level": "no_block", "expires": "never"}`, "allowlist.entry needs an IP address"},
		{"no address, network or host", `{"address": "office"` + rest, `"office" is no IP address`},
		{"address with a key", `{"address": "ip 203.0.113.42"` + rest, "is no IP address"},
		{"network with a length that is none", `{"address": "203.0.113.0/33"` + rest, `"203.0.113.0/33" is no IP address`},
		{"host without a dot", `{"address": "localhost"` + rest, `"localhost" is no IP address`},
		{"no label", `{"address": "203.0.113.42", "level": "no_block", "expires": "never"}`, "allowlist.entry 203.0.113.42.label:"},
		{"label too long", `{"address": "203.0.113.42", "label": "` + strings.Repeat("ü", 65) + `", "level": "no_block", "expires": "never"}`, "allowlist.entry 203.0.113.42.label:"},
		{"no level", `{"address": "203.0.113.42", "label": "x", "expires": "never"}`, "allowlist.entry 203.0.113.42.level:"},
		{"unknown level", `{"address": "203.0.113.42", "label": "x", "level": "allow", "expires": "never"}`, "allowlist.entry 203.0.113.42.level:"},
		{"quiet without bypass_waf", `{"address": "203.0.113.42", "label": "x", "level": "no_block", "quiet": true, "expires": "never"}`, "allowlist.entry 203.0.113.42.quiet:"},
		{"no expiry", `{"address": "203.0.113.42", "label": "x", "level": "no_block"}`, "allowlist.entry 203.0.113.42.expires:"},
		{"expiry not in UTC", `{"address": "203.0.113.42", "label": "x", "level": "no_block", "expires": "2026-11-30T00:00:00+01:00"}`, "allowlist.entry 203.0.113.42.expires:"},
		{"expiry is a duration", `{"address": "203.0.113.42", "label": "x", "level": "no_block", "expires": "7d"}`, "allowlist.entry 203.0.113.42.expires:"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := check(t, fmt.Sprintf(`{"entries": [{"address": "192.0.2.1"%s, %s]}`, rest, c.entry))
			if contract.CodeOf(err) != contract.CodeConfig || !strings.Contains(err.Error(), c.key) {
				t.Errorf("%v, want an error with %q", err, c.key)
			}
		})
	}
	entry := EntryConfig{Address: "203.0.113.42", Label: strings.Repeat("ü", 64), Level: allow.NoBlock, Expires: allow.Never}
	a := AllowlistConfig{Entries: slices.Repeat([]EntryConfig{entry}, 1024)}
	if err := a.Check(); err != nil {
		t.Errorf("1024 entries: %v", err)
	}
	a.Entries = append(a.Entries, entry)
	if err := a.Check(); err == nil || !strings.Contains(err.Error(), "allowlist.entry:") {
		t.Errorf("1025 entries: %v", err)
	}
}

func TestPartsOfAnAddress(t *testing.T) {
	for address, want := range map[string][3]string{
		"203.0.113.42":     {"203.0.113.42", "", ""},
		"2001:db8::1":      {"2001:db8::1", "", ""},
		"198.51.100.0/24":  {"", "198.51.100.0/24", ""},
		"2001:db8::/48":    {"", "2001:db8::/48", ""},
		"home.example.net": {"", "", "home.example.net"},
	} {
		entry := EntryConfig{Address: address}
		if ip, cidr, host := entry.Parts(); [3]string{ip, cidr, host} != want {
			t.Errorf("%s: %q, %q, %q", address, ip, cidr, host)
		}
	}
}
