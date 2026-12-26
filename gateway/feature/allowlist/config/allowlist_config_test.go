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
		{"ip": "203.0.113.42", "label": "Office", "level": "no_block", "expires": "never"},
		{"cidr": "198.51.100.0/24", "label": "Agency", "level": "no_block", "expires": "2026-11-30T00:00:00Z"},
		{"host": "home.example.net", "label": "Home office", "level": "bypass_waf", "expires": "2026-11-02T00:00:00Z"},
		{"ip": "2001:db8::1", "label": "Admin IPv6", "level": "no_block", "expires": "never"}]}`)
	if err != nil || len(a.Entries) != 4 || a.Entries[2].Host != "home.example.net" || a.Entries[2].Level != allow.BypassWAF {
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
		{"ip and cidr", `{"ip": "203.0.113.42", "cidr": "203.0.113.0/24"` + rest, "allowlist.entries[1] needs exactly one"},
		{"ip and host", `{"ip": "203.0.113.42", "host": "home.example.net"` + rest, "allowlist.entries[1] needs exactly one"},
		{"no address", `{"label": "x", "level": "no_block", "expires": "never"}`, "allowlist.entries[1] needs exactly one"},
		{"no ip", `{"ip": "office"` + rest, "allowlist.entries[1].ip:"},
		{"ip too long", `{"ip": "` + strings.Repeat("1", 46) + `"` + rest, "allowlist.entries[1].ip:"},
		{"cidr without a length", `{"cidr": "203.0.113.0"` + rest, "allowlist.entries[1].cidr:"},
		{"host without a dot", `{"host": "localhost"` + rest, "allowlist.entries[1].host:"},
		{"no label", `{"ip": "203.0.113.42", "level": "no_block", "expires": "never"}`, "allowlist.entries[1].label:"},
		{"label too long", `{"ip": "203.0.113.42", "label": "` + strings.Repeat("ü", 65) + `", "level": "no_block", "expires": "never"}`, "allowlist.entries[1].label:"},
		{"no level", `{"ip": "203.0.113.42", "label": "x", "expires": "never"}`, "allowlist.entries[1].level:"},
		{"unknown level", `{"ip": "203.0.113.42", "label": "x", "level": "allow", "expires": "never"}`, "allowlist.entries[1].level:"},
		{"no expiry", `{"ip": "203.0.113.42", "label": "x", "level": "no_block"}`, "allowlist.entries[1].expires:"},
		{"expiry not in UTC", `{"ip": "203.0.113.42", "label": "x", "level": "no_block", "expires": "2026-11-30T00:00:00+01:00"}`, "allowlist.entries[1].expires:"},
		{"expiry is a duration", `{"ip": "203.0.113.42", "label": "x", "level": "no_block", "expires": "7d"}`, "allowlist.entries[1].expires:"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := check(t, fmt.Sprintf(`{"entries": [{"ip": "192.0.2.1"%s, %s]}`, rest, c.entry))
			if contract.CodeOf(err) != contract.CodeConfig || !strings.Contains(err.Error(), c.key) {
				t.Errorf("%v, want an error with %q", err, c.key)
			}
		})
	}
	entry := EntryConfig{IP: "203.0.113.42", Label: strings.Repeat("ü", 64), Level: allow.NoBlock, Expires: allow.Never}
	a := AllowlistConfig{Entries: slices.Repeat([]EntryConfig{entry}, 1024)}
	if err := a.Check(); err != nil {
		t.Errorf("1024 entries: %v", err)
	}
	a.Entries = append(a.Entries, entry)
	if err := a.Check(); err == nil || !strings.Contains(err.Error(), "allowlist.entries:") {
		t.Errorf("1025 entries: %v", err)
	}
}
