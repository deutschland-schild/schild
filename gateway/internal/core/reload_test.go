//go:build !release

package core_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/caddyplugin"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	allowlist "github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/impl"
)

func siteFile(t *testing.T, h *apptest.Harness) (path, text string) {
	t.Helper()
	path = filepath.Join(h.Dir, "schild.yaml")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, string(b)
}

func onAllowlist(t *testing.T, h *apptest.Harness, ip string) bool {
	level, _, _ := core.RunningModule[*allowlist.AllowlistService](t, h.Gateway).MatchFor(netip.MustParseAddr(ip), "", time.Now())
	return level != ""
}

// TestReloadOfSettings: a changed schild.yaml reaches the running gateway,
// which keeps its store, its gate and the counters of the behaviour rules (AC-2 of
// RFC-0153). Going back to the old file brings the settings before it back.
func TestReloadOfSettings(t *testing.T) {
	t.Parallel()
	h := apptest.New(t, apptest.Options{})
	path, text := siteFile(t, h)
	store, gate, counters := apptest.DatabaseOf(h.Gateway), apptest.GateOf(h.Gateway), h.Gateway.Engine().EngineState

	next := text + "waiting_page: {enabled: false}\nretention: {max_size_mb: 300}\n"
	settings := h.AllModuleSettings()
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
	if len(h.BehaviourSettings().RateLimits) != 1 || c.WaitingPage.On() || c.Retention.MaxSizeMB != 300 {
		t.Errorf("settings after the reload: %+v %+v %+v", h.BehaviourSettings().RateLimits, c.WaitingPage, c.Retention)
	}
	if apptest.DatabaseOf(h.Gateway) != store || apptest.GateOf(h.Gateway) != gate || h.Gateway.Engine().EngineState != counters {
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
	path, text := siteFile(t, h)
	before := h.Gateway.ConfigHash()
	next := []byte(text + "waiting_page: {enabled: false}\n")
	if err := os.WriteFile(path, next, 0o600); err != nil {
		t.Fatal(err)
	}
	change, err := h.Gateway.CheckLoad(t.Context(), path, next, nil, false, apptest.LoadModulesWith(t, caddyplugin.Modules(), h.AllModuleSettings()))
	if err != nil {
		t.Fatal(err)
	}
	if h.Gateway.ConfigHash() != before {
		t.Error("a file that is not in force counts")
	}
	if err := change.Apply(t.Context()); err != nil {
		t.Fatal(err)
	}
	if h.Gateway.ConfigHash() == before {
		t.Error("the config version stayed")
	}
}

// TestReloadNamesStartOnlySettings: a reload never drops a change silently.
// It refuses keys that only a start reads and names each.
func TestReloadNamesStartOnlySettings(t *testing.T) {
	t.Parallel()
	h := apptest.New(t, apptest.Options{})
	path, text := siteFile(t, h)
	next := text + "ingress: {trusted_proxies: [192.0.2.0/24]}\nretention: {raw_ip_days: 3, max_size_mb: 300}\n"
	_, err := h.Gateway.CheckSite(path, []byte(next))
	var start *core.StartOnlyError
	if !errors.As(err, &start) || !slices.Equal(start.Keys, []string{"ingress.trusted_proxies", "retention.raw_ip_days"}) {
		t.Fatalf("err %v", err)
	}
	if h.Gateway.Config().Retention.MaxSizeMB == 300 {
		t.Error("a refused reload changed a setting")
	}
	// The same settings written differently are no change.
	if _, err := h.Gateway.CheckSite(path, []byte("# a comment\n"+text+"waiting_page: {enabled: true}\n")); err != nil {
		t.Errorf("a default written out: %v", err)
	}
	if _, err := h.Gateway.CheckSite(path, []byte(text+"unknown_key: 1\n")); err == nil {
		t.Error("an invalid file passed")
	}
}
