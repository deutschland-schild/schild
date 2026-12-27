//go:build !release

package test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/allowlist/allowlisttest"
	"github.com/deutschland-schild/schild/gateway/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
)

func onAllowlist(t *testing.T, h *apptest.Harness, ip string) bool {
	level, _, _ := apptest.ModuleOf[*allowlisttest.AllowlistService](h.Gateway).MatchFor(netip.MustParseAddr(ip), "", time.Now())
	return !level.IsZero()
}

// TestReloadOfSettings: a config with other settings reaches the running gateway,
// which keeps its store, its gate and the counters of the behaviour rules (AC-2 of
// RFC-0153). Going back to the old ones brings the settings before it back.
func TestReloadOfSettings(t *testing.T) {
	t.Parallel()
	h := apptest.New(t, apptest.Options{})
	store, gate, counters := apptest.DatabaseOf(h.Gateway), apptest.GateOf(h.Gateway), apptest.BehaviourOf(h.Gateway).Engine.EngineState

	settings := h.AllModuleSettings()
	settings["hot_path"] = `{"waiting_page": false}`
	settings["storage"] = `{"retention": {"max_size_mb": 300}}`
	settings["allowlist"] = strings.Replace(settings["allowlist"], "192.0.2.10", "192.0.2.77", 1)
	settings["behaviour"] = `{"rate_limits": [{"id": "shop-search", "route": "/suche", "limit": 5, "per": "1m", "mode": "observe"}]}`
	change, err := h.Gateway.CheckLoad(t.Context(), h.Settings, nil, apptest.LoadModulesWith(t, caddymodule.Modules(), settings))
	if err != nil {
		t.Fatal(err)
	}
	if !onAllowlist(t, h, "192.0.2.10") || len(h.BehaviourSettings().RateLimits) != 0 {
		t.Fatal("the check changed the running settings")
	}
	if err := change.Apply(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if onAllowlist(t, h, "192.0.2.10") || !onAllowlist(t, h, "192.0.2.77") {
		t.Error("the allowlist of the new config is not in force")
	}
	if len(h.BehaviourSettings().RateLimits) != 1 || gate.WaitingPage() || h.Module[storage.Storage]().Retention().MaxSizeMB != 300 {
		t.Errorf("settings after the reload: %+v %+v %+v", h.BehaviourSettings().RateLimits, gate.WaitingPage(), h.Module[storage.Storage]().Retention())
	}
	if apptest.DatabaseOf(h.Gateway) != store || apptest.GateOf(h.Gateway) != gate || apptest.BehaviourOf(h.Gateway).Engine.EngineState != counters {
		t.Error("the reload built new state")
	}
	back, err := h.Gateway.CheckLoad(t.Context(), h.Settings, nil, apptest.LoadModulesWith(t, caddymodule.Modules(), h.AllModuleSettings()))
	if err != nil {
		t.Fatal(err)
	}
	if err := back.Apply(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if !onAllowlist(t, h, "192.0.2.10") || onAllowlist(t, h, "192.0.2.77") || len(h.BehaviourSettings().RateLimits) != 0 {
		t.Error("the old config did not bring its settings back")
	}
}

// TestConfigVersionOfAReload: the config version the agent API shows is that of the
// settings in force. Changed ones count once they are loaded.
func TestConfigVersionOfAReload(t *testing.T) {
	t.Parallel()
	h := apptest.New(t, apptest.Options{})
	before := apptest.ConfigHashOf(h.Gateway)
	settings := h.AllModuleSettings()
	settings["hot_path"] = `{"waiting_page": false}`
	change, err := h.Gateway.CheckLoad(t.Context(), h.Settings, nil, apptest.LoadModulesWith(t, caddymodule.Modules(), settings))
	if err != nil {
		t.Fatal(err)
	}
	if apptest.ConfigHashOf(h.Gateway) != before {
		t.Error("a config that is not in force counts")
	}
	if err := change.Apply(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if apptest.ConfigHashOf(h.Gateway) == before {
		t.Error("the config version stayed")
	}
}

// TestReloadNamesStartOnlySettings: a reload never drops a change silently.
// It refuses keys that only a start reads and names each.
func TestReloadNamesStartOnlySettings(t *testing.T) {
	t.Parallel()
	h := apptest.New(t, apptest.Options{})
	next := h.Settings
	next.NodeName, next.HealthListen = "other", "127.0.0.1:8790"
	_, err := h.Gateway.CheckLoad(t.Context(), next, nil, apptest.LoadModulesWith(t, caddymodule.Modules(), h.AllModuleSettings()))
	var start *core.StartOnlyError
	if !errors.As(err, &start) || !slices.Equal(start.Keys, []string{"health_listen", "node_name"}) {
		t.Fatalf("err %v", err)
	}
	// A module has such settings as well.
	settings := h.AllModuleSettings()
	settings["storage"] = `{"retention": {"raw_ip_days": 3, "max_size_mb": 300}}`
	settings["hot_path"] = `{"waiting_page": false, "connections": {"max_open": 9000}}`
	_, err = h.Gateway.CheckLoad(t.Context(), h.Settings, nil, apptest.LoadModulesWith(t, caddymodule.Modules(), settings))
	if !errors.As(err, &start) || !slices.Equal(start.Keys, []string{"hot_path.connections.max_open", "storage.retention.raw_ip_days"}) {
		t.Fatalf("err %v", err)
	}
	// A default written out is no change.
	settings["hot_path"], settings["storage"] = `{"waiting_page": false, "expose_server_headers": true}`, `{"retention": {"max_size_mb": 300}}`
	change, err := h.Gateway.CheckLoad(t.Context(), h.Settings, nil, apptest.LoadModulesWith(t, caddymodule.Modules(), settings))
	if err != nil {
		t.Fatalf("a default written out: %v", err)
	}
	change.Discard()
}
