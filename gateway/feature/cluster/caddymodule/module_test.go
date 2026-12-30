package caddymodule

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
)

const inGroup = `{"enabled": true, "listen": "10.0.0.2:8790", "secret_file": "/x", "shutdown_delay": "3s"}`

func load(t *testing.T, raw string) (*ClusterServiceFactory, error) {
	t.Helper()
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	m, err := ctx.LoadModuleByID("schild.cluster", json.RawMessage(raw))
	if err != nil {
		return nil, err
	}
	return m.(*ClusterServiceFactory), nil
}

// Caddy fills the module from its JSON, with the defaults for what is not set.
func TestSettingsFromCaddy(t *testing.T) {
	m, err := load(t, inGroup)
	if err != nil {
		t.Fatal(err)
	}
	if !m.Enabled || m.Listen != "10.0.0.2:8790" || m.ShutdownDelay != caddy.Duration(3*time.Second) {
		t.Errorf("settings %+v", m.ClusterConfig)
	}
	if m, err = load(t, `{}`); err != nil || m.Enabled || m.ShutdownDelay != caddy.Duration(15*time.Second) {
		t.Errorf("without settings the gateway is in a group: %v", err)
	}
	for _, refused := range []string{`{"enabled": true}`, `{"no_such_key": 1}`} {
		if _, err := load(t, refused); err == nil {
			t.Errorf("%s was not refused", refused)
		}
	}
}

// Settings that are missing after a start in a group count as a change, so a reload
// without them is refused.
func TestStartOnlyChanges(t *testing.T) {
	running, err := load(t, inGroup)
	if err != nil {
		t.Fatal(err)
	}
	for next, want := range map[string][]string{
		inGroup: nil,
		`{}`:    {"cluster.enabled", "cluster.listen", "cluster.secret_file"},
	} {
		m, err := load(t, next)
		if err != nil {
			t.Fatal(err)
		}
		if got := m.StartOnlyChanges(running); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", next, got, want)
		}
	}
}
