//go:build !release

package config

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract/testkeys"
)

// parse reads the settings as Caddy does: decode, defaults, check.
func parse(raw string) (*ServerCheckConfig, error) {
	c := new(ServerCheckConfig)
	if err := caddy.StrictUnmarshalJSON([]byte(raw), c); err != nil {
		return nil, err
	}
	c.SetDefaults()
	return c, c.Check()
}

func TestServerCheckDefaults(t *testing.T) {
	t.Parallel()
	c, err := parse(`{}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Agents.Enabled {
		t.Errorf("agents on by default: %+v", c)
	}
	if c.ReportDir != "/var/lib/schild/host-check" || c.KeepReports != 30 || c.Agents.Interval != caddy.Duration(24*time.Hour) || c.Agents.EnrolmentCodeLifetime != caddy.Duration(30*time.Minute) {
		t.Errorf("defaults: %+v", c)
	}
	if c.Agents.Listen != "" {
		t.Errorf("agents.listen has the default %q, and the operator has to choose it", c.Agents.Listen)
	}
}

func TestServerCheckAllSettings(t *testing.T) {
	t.Parallel()
	a, b, old := testkeys.Get("agent-a"), testkeys.Get("agent-b"), testkeys.Get("agent-c")
	c, err := parse(fmt.Sprintf(`{"report_dir": "/var/lib/schild/host-check", "keep_reports": 365,
		"agents": {"enabled": true, "listen": "0.0.0.0:8790", "tls": {"cert_file": "/etc/schild/tls/agents.crt", "key_file": "/etc/schild/tls/agents.key"},
			"interval": "5m", "enrolment_code_lifetime": "1d",
			"keys": [{"keyid": %q, "public_key": %q}, {"keyid": %q, "public_key": %q}, {"keyid": %q, "public_key": %q, "revoked": true, "hostname": "old-app.example"}]}}`,
		a.KeyID, a.Public, b.KeyID, b.Public, old.KeyID, old.Public))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Agents.Enabled || len(c.Agents.Keys) != 3 || !c.Agents.Keys[2].Revoked || c.Agents.Keys[2].Hostname != "old-app.example" {
		t.Errorf("settings: %+v", c)
	}
}

func TestServerCheckLimits(t *testing.T) {
	t.Parallel()
	a, b := testkeys.Get("agent-a"), testkeys.Get("agent-b")
	key := func(keyid, public, more string) string {
		return fmt.Sprintf(`{"agents": {"keys": [{"keyid": %q, "public_key": %q%s}]}}`, keyid, public, more)
	}
	two := func(id1, pub1, id2, pub2 string) string {
		return fmt.Sprintf(`{"agents": {"keys": [{"keyid": %q, "public_key": %q}, {"keyid": %q, "public_key": %q}]}}`, id1, pub1, id2, pub2)
	}
	many, _ := json.Marshal(map[string]any{"agents": map[string]any{"keys": make([]AgentKey, 257)}})
	for _, c := range []struct{ name, raw, want string }{
		{"no report kept", `{"keep_reports": -1}`, "server_check.keep_reports"},
		{"too many reports", `{"keep_reports": 366}`, "server_check.keep_reports"},
		{"relative report dir", `{"report_dir": "reports"}`, "server_check.report_dir"},
		{"long report dir", `{"report_dir": "/` + strings.Repeat("a", 512) + `"}`, "server_check.report_dir"},
		{"report dir with a space", `{"report_dir": "/var/my reports"}`, "server_check.report_dir"},
		{"relative tls_cert", `{"agents": {"tls": {"cert_file": "a.crt"}}}`, "server_check.agents.tls.cert_file"},
		{"relative tls_key", `{"agents": {"tls": {"key_file": "a.key"}}}`, "server_check.agents.tls.key_file"},
		{"listen without a port", `{"agents": {"listen": "10.0.0.1"}}`, "server_check.agents.listen"},
		{"listen with a URL", `{"agents": {"listen": "https://10.0.0.1:8790"}}`, "server_check.agents.listen"},
		{"interval too short", `{"agents": {"interval": "4m"}}`, "server_check.agents.interval"},
		{"interval too long", `{"agents": {"interval": "169h"}}`, "server_check.agents.interval"},
		{"code too short", `{"agents": {"enrolment_code_lifetime": "4m"}}`, "server_check.agents.enrolment_code_lifetime"},
		{"code too long", `{"agents": {"enrolment_code_lifetime": "1441m"}}`, "server_check.agents.enrolment_code_lifetime"},
		{"too many keys", string(many), "server_check.agents.keys: more than 256"},
		{"no keyid", key("", a.Public, ""), "keyid"},
		{"keyid in upper case", key("Agent", a.Public, ""), "keyid"},
		{"long keyid", key(strings.Repeat("a", 129), a.Public, ""), "keyid"},
		{"no public key", key("a", "", ""), "public_key of a"},
		{"public key without its kind", key("a", strings.TrimPrefix(a.Public, "ed25519:"), ""), "public_key of a"},
		{"hostname in upper case", key("a", a.Public, `, "hostname": "App"`), "hostname"},
		{"long hostname", key("a", a.Public, `, "hostname": "`+strings.Repeat("a", 254)+`"`), "hostname"},
		{"the same key id twice", two(a.KeyID, a.Public, a.KeyID, b.Public), "duplicate keyid"},
		{"one public key under two key ids", two(a.KeyID, a.Public, b.KeyID, a.Public), "duplicate public key"},
		{"unknown key", `{"external_scan": true}`, "external_scan"},
		{"unknown key of the agents", `{"agents": {"no_such_key": 1}}`, "no_such_key"},
	} {
		if _, err := parse(c.raw); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	for _, valid := range []string{`{"keep_reports": 1}`, `{"agents": {"listen": ":8790"}}`, `{"agents": {"listen": "[fd00::1]:8790"}}`, `{"agents": {"interval": "7d", "enrolment_code_lifetime": "5m"}}`} {
		if _, err := parse(valid); err != nil {
			t.Errorf("%s: %v", valid, err)
		}
	}
}

// A TEST ONLY key is found by the key itself, and one that is revoked is no finding.
func TestTestKeys(t *testing.T) {
	t.Parallel()
	a, old := testkeys.Get("agent-a"), testkeys.Get("agent-c")
	c := ServerCheckConfig{Agents: AgentsConfig{Keys: []AgentKey{
		{KeyID: "agent-1/2026-11", PublicKey: a.Public},
		{KeyID: old.KeyID, PublicKey: old.Public, Revoked: true},
	}}}
	r := c.TestKeys()
	if len(r.Findings) != 1 || r.Findings[0].Kind != "test_key" || r.Findings[0].Where != "server_check.agents.keys" {
		t.Errorf("findings: %+v", r.Findings)
	}
}
