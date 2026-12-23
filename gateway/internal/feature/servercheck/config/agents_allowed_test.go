package config

import (
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/keys"
)

// ADR-0012: app servers with schild-agent are not part of the first gateway
// version; the server check of the gateway itself stays.
func TestCheckAgentsAllowed(t *testing.T) {
	t.Parallel()
	env := func(v string) func(string) string { return func(string) string { return v } }
	withKey := AgentsConfig{Keys: []AgentKey{{KeyID: "a"}}}
	cases := []struct {
		name    string
		c       ServerCheckConfig
		env     string
		release bool
		ok      bool
	}{
		{"nothing set", ServerCheckConfig{}, "", false, true},
		{"server check only", ServerCheckConfig{ReportDir: "/srv/reports"}, "", false, true},
		{"agents on", ServerCheckConfig{Agents: AgentsConfig{Enabled: true}}, "", false, false},
		{"agent keys", ServerCheckConfig{Agents: withKey}, "", false, false},
		{"test switch", ServerCheckConfig{Agents: AgentsConfig{Enabled: true}}, "1", false, true},
		// ADR-0012: release builds ignore the test switch.
		{"test switch in a release build", ServerCheckConfig{Agents: AgentsConfig{Enabled: true}}, "1", true, false},
		{"agent keys with the switch in a release build", ServerCheckConfig{Agents: withKey}, "1", true, false},
		{"server check only in a release build", ServerCheckConfig{ReportDir: "/srv/reports"}, "1", true, true},
	}
	for _, c := range cases {
		err := c.c.checkAgentsAllowed(env(c.env), c.release)
		if c.release && err != nil && !strings.Contains(err.Error(), "ignored in release builds") {
			t.Errorf("%s: message %q does not say the switch is ignored", c.name, err)
		}
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
		if err != nil && !strings.Contains(err.Error(), "not part of this version") {
			t.Errorf("%s: message %q", c.name, err)
		}
	}
}

// The exported check follows the build: the switch works only without
// -tags release.
func TestCheckAgentsAllowedFollowsBuild(t *testing.T) {
	t.Parallel()
	c := ServerCheckConfig{Agents: AgentsConfig{Enabled: true}}
	err := c.CheckAgentsAllowed(func(string) string { return "1" })
	if (err != nil) != keys.Release {
		t.Fatalf("release build %v: %v", keys.Release, err)
	}
}
