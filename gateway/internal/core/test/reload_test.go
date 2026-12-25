//go:build !release

package test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/caddyplugin"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	allowlist "github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
)

func onAllowlist(t *testing.T, h *apptest.Harness, ip string) bool {
	level, _, _ := apptest.ModuleOf[*allowlist.AllowlistService](h.Gateway).MatchFor(netip.MustParseAddr(ip), "", time.Now())
	return level != ""
}

// TestReloadOfSettings: a changed schild.yaml reaches the running gateway,
// which keeps its store, its gate and the counters of the behaviour rules (AC-2 of
// RFC-0153). Going back to the old file brings the settings before it back.
func TestReloadOfSettings(t *testing.T) {
	t.Parallel()
	h := apptest.New(t, apptest.Options{})
	path, text := apptest.SiteFile(t, h)
	store, gate, counters := apptest.DatabaseOf(h.Gateway), apptest.GateOf(h.Gateway), apptest.BehaviourOf(h.Gateway).Engine.EngineState

	next := text + "waiting_page: {enabled: false}\n"
	settings := h.AllModuleSettings()
	settings["storage"] = `{"retention": {"max_size_mb": 300}}`
	settings["allowlist"] = strings.Replace(settings["allowlist"], "192.0.2.10", "192.0.2.77", 1)
	settings["behaviour"] = `{"rate_limits": [{"id": "shop-search", "route": "/suche", "limit": 5, "per": "1m", "mode": "observe"}]}`
	change, err := h.Gateway.CheckLoad(t.Context(), path, []byte(next), nil, false, apptest.LoadModulesWith(t, caddyplugin.Modules(), settings))
	if err != nil {
		t.Fatal(err)
	}
	if !onAllowlist(t, h, "192.0.2.10") || len(h.BehaviourSettings().RateLimits) != 0 {
		t.Fatal("the check changed the running settings")
	}
	if err := change.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	c := h.Gateway.Config()
	if onAllowlist(t, h, "192.0.2.10") || !onAllowlist(t, h, "192.0.2.77") {
		t.Error("the allowlist of the new config is not in force")
	}
	if len(h.BehaviourSettings().RateLimits) != 1 || c.WaitingPage.On() || h.Module[storage.Storage]().Retention().MaxSizeMB != 300 {
		t.Errorf("settings after the reload: %+v %+v %+v", h.BehaviourSettings().RateLimits, c.WaitingPage, h.Module[storage.Storage]().Retention())
	}
	if apptest.DatabaseOf(h.Gateway) != store || apptest.GateOf(h.Gateway) != gate || apptest.BehaviourOf(h.Gateway).Engine.EngineState != counters {
		t.Error("the reload built new state")
	}
	back, err := h.Gateway.CheckLoad(t.Context(), path, []byte(text), nil, false, apptest.LoadModulesWith(t, caddyplugin.Modules(), h.AllModuleSettings()))
	if err != nil {
		t.Fatal(err)
	}
	if err := back.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !onAllowlist(t, h, "192.0.2.10") || onAllowlist(t, h, "192.0.2.77") || len(h.BehaviourSettings().RateLimits) != 0 {
		t.Error("the old file did not bring its settings back")
	}
}

// TestConfigVersionOfAReload: the config version the agent API shows is that of the
// schild.yaml in force. A changed file counts once it is loaded.
func TestConfigVersionOfAReload(t *testing.T) {
	t.Parallel()
	h := apptest.New(t, apptest.Options{})
	path, text := apptest.SiteFile(t, h)
	before := apptest.ConfigHashOf(h.Gateway)
	next := []byte(text + "waiting_page: {enabled: false}\n")
	if err := os.WriteFile(path, next, 0o600); err != nil {
		t.Fatal(err)
	}
	change, err := h.Gateway.CheckLoad(t.Context(), path, next, nil, false, apptest.LoadModulesWith(t, caddyplugin.Modules(), h.AllModuleSettings()))
	if err != nil {
		t.Fatal(err)
	}
	if apptest.ConfigHashOf(h.Gateway) != before {
		t.Error("a file that is not in force counts")
	}
	if err := change.Apply(t.Context()); err != nil {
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
	path, text := apptest.SiteFile(t, h)
	next := text + "ingress: {trusted_proxies: [192.0.2.0/24]}\nwaiting_page: {enabled: false}\n"
	_, err := h.Gateway.CheckSite(path, []byte(next))
	var start *core.StartOnlyError
	if !errors.As(err, &start) || !slices.Equal(start.Keys, []string{"ingress.trusted_proxies"}) {
		t.Fatalf("err %v", err)
	}
	if !h.Gateway.Config().WaitingPage.On() {
		t.Error("a refused reload changed a setting")
	}
	// A module has such settings as well.
	settings := h.AllModuleSettings()
	settings["storage"] = `{"retention": {"raw_ip_days": 3, "max_size_mb": 300}}`
	_, err = h.Gateway.CheckLoad(t.Context(), path, []byte(text), nil, false, apptest.LoadModulesWith(t, caddyplugin.Modules(), settings))
	if !errors.As(err, &start) || !slices.Equal(start.Keys, []string{"storage.retention.raw_ip_days"}) {
		t.Fatalf("err %v", err)
	}
	// The same settings written differently are no change.
	if _, err := h.Gateway.CheckSite(path, []byte("# a comment\n"+text+"waiting_page: {enabled: true}\n")); err != nil {
		t.Errorf("a default written out: %v", err)
	}
	if _, err := h.Gateway.CheckSite(path, []byte(text+"unknown_key: 1\n")); err == nil {
		t.Error("an invalid file passed")
	}
}
