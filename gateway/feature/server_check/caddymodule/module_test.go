//go:build !release

package caddymodule

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract/preflight"
	"github.com/deutschland-schild/schild/contract/testkeys"
	"github.com/deutschland-schild/schild/gateway/feature/server_check/server_checktest"
)

// load has Caddy make the module from its JSON.
func load(t *testing.T, raw string) (*ServerCheckServiceFactory, error) {
	t.Helper()
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	m, err := ctx.LoadModuleByID("schild.server_check", json.RawMessage(raw))
	if err != nil {
		return nil, err
	}
	return m.(*ServerCheckServiceFactory), nil
}

// Caddy fills the module from its JSON, with the defaults for what is not set.
func TestSettingsFromCaddy(t *testing.T) {
	m, err := load(t, `{"keep_reports": 7}`)
	if err != nil {
		t.Fatal(err)
	}
	if m.KeepReports != 7 || m.ReportDir != "/var/lib/schild/host-check" {
		t.Errorf("settings %+v", m.ServerCheckConfig)
	}
	if m, err = load(t, `{}`); err != nil || m.Agents.Enabled {
		t.Errorf("without settings: %v, agents %v", err, m != nil && m.Agents.Enabled)
	}
	for _, refused := range []string{`{"keep_reports": 366}`, `{"no_such_key": 1}`} {
		if _, err := load(t, refused); err == nil {
			t.Errorf("%s was not refused", refused)
		}
	}
}

// Caddy refuses agents (ADR-0012), and with the switch of the test lab still a TEST ONLY
// key, unless the test lab allows that too.
func TestAgentsAreRefused(t *testing.T) {
	k := testkeys.Get("agent-a")
	agents := fmt.Sprintf(`{"agents": {"keys": [{"keyid": "agent-1", "public_key": %q}]}}`, k.Public)
	t.Setenv(server_checktest.AllowAgentsEnv, "")
	t.Setenv(preflight.OverrideEnv, "")
	if _, err := load(t, agents); err == nil || !strings.Contains(err.Error(), "not part of this version") {
		t.Errorf("agents: %v", err)
	}
	t.Setenv(server_checktest.AllowAgentsEnv, "1")
	if _, err := load(t, agents); err == nil || !strings.Contains(err.Error(), "TEST ONLY key") {
		t.Errorf("a test key: %v", err)
	}
	t.Setenv(preflight.OverrideEnv, "1")
	if _, err := load(t, agents); err != nil {
		t.Errorf("in the test lab: %v", err)
	}
}
