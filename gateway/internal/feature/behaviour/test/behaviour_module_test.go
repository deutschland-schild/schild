//go:build !release

package test

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/caddyplugin"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/stored_blocks"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// reload loads the settings of h again.
func reload(t *testing.T, h *apptest.Harness) {
	t.Helper()
	change, err := h.Gateway.CheckLoad(t.Context(), h.Settings, nil, apptest.LoadModulesWith(t, caddyplugin.Modules(), h.AllModuleSettings()))
	if err != nil {
		t.Fatal(err)
	}
	if err := change.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// TestGatewayWithoutBehaviour: a build without the module serves the website, and nobody can switch on what nothing would apply.
func TestGatewayWithoutBehaviour(t *testing.T) {
	apptest.Parallel(t)
	h := apptest.New(t, apptest.Options{Without: apptest.NoBehaviour})
	h.Login()
	if got := h.Visit("GET", "/", "203.0.113.5", "", "").StatusCode; got != http.StatusOK {
		t.Fatalf("a request: %d", got)
	}
	if code, b := h.API("GET", "/overview", nil); code != http.StatusOK {
		t.Errorf("overview: %d %s", code, b)
	}
	for path, change := range map[string]map[string]any{
		"/blocks":                nil,
		"/behaviour/rate-limits": nil,
		"/behaviour/settings":    {"scenarios": map[string]any{"path_probing": "block"}},
		"/distributed/settings":  {"detectors": map[string]any{"route_wave": "respond"}},
	} {
		method := "GET"
		if change != nil {
			method = "PATCH"
		}
		if code, b := h.API(method, path, change); code != http.StatusServiceUnavailable || !strings.Contains(string(b), "sind auf diesem Gateway nicht aktiv") {
			t.Errorf("%s %s: %d %s, want the page to say that this is not active", method, path, code, b)
		}
	}
}

// TestSettingsOfAnOlderVersion: what an older version kept in the settings overlay holds after
// the update. The module takes it over once: later it reads its own key only.
func TestSettingsOfAnOlderVersion(t *testing.T) {
	apptest.Parallel(t)
	const runtimeConfigKey = "behaviour_runtime_config_v1"
	old := `{"behaviour":{"scenarios":{"path_probing":{"mode":"off","thresholds":{"count":33}}},"preset_limit_modes":{"preset-wordpress-login":"observe"},"distributed":{"detectors":{"route_wave":{"mode":"respond"}}}},"retention":{"raw_ip_days":3}}`
	h := apptest.New(t, apptest.Options{})
	if err := apptest.DatabaseOf(h.Gateway).Put(t.Context(), apptest.OverlayKey, []byte(old)); err != nil {
		t.Fatal(err)
	}
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	check := func(h *apptest.Harness, mode string) {
		t.Helper()
		s := h.BehaviourSettings()
		if s.Scenarios.PathProbing.Mode != mode || s.Scenarios.PathProbing.Thresholds.Count != 33 || s.PresetLimitModes["preset-wordpress-login"] != "observe" || s.Detectors.RouteWave.Mode != "respond" {
			t.Errorf("settings: %+v", s)
		}
		if h.Module[storage.Storage]().Retention().RawIPDays != 3 || apptest.SettingsDropped(h.Gateway) || h.Module[behaviour.Rules]().SettingsDropped() {
			t.Error("the other settings of the overlay are not in force")
		}
		if raw, err := apptest.DatabaseOf(h.Gateway).Get(t.Context(), apptest.OverlayKey); err != nil || string(raw) != old {
			t.Errorf("the old value: %s %v", raw, err)
		}
		if _, err := apptest.DatabaseOf(h.Gateway).Get(t.Context(), runtimeConfigKey); err != nil {
			t.Errorf("the new key: %v", err)
		}
	}
	h = apptest.New(t, apptest.Options{Dir: h.Dir})
	check(h, "off")
	if err := h.Module[behaviour.Rules]().ChangeScenarios(t.Context(), map[string]string{config.ScenarioPathProbing: "block"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	check(apptest.New(t, apptest.Options{Dir: h.Dir}), "block")
}

// TestAWaveOutlivesAReload: a distributed attack that is answered with a tight
// limit is still answered after a reload.
func TestAWaveOutlivesAReload(t *testing.T) {
	apptest.Parallel(t)
	h := apptest.New(t, apptest.Options{ModuleSettings: map[string]string{"behaviour": `{"presets": ["wordpress"], "distributed": {"detectors": {"route_wave": {"mode": "respond"}}}}`}})
	if err := apptest.SetInstalledAt(t.Context(), h.Gateway, time.Now().Add(-30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	before := apptest.BehaviourOf(h.Gateway).Engine
	login := func(i int) *behaviour_engine.Request {
		return &behaviour_engine.Request{Time: time.Now(), IP: netip.MustParseAddr(fmt.Sprintf("198.18.%d.%d", i/250, i%250+1)),
			Client: events.Client{Geo: events.Geo{Country: "DE", NetClass: netclass.Hosting}}, Host: "shop.example", Method: "POST", Path: "/wp-login.php",
			UserAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0"}
	}
	waves := func(e *behaviour_engine.Engine) int {
		_, _, _, _, n := e.DistSizes()
		return n
	}
	for i := range 400 {
		before.Observe(login(i), behaviour_engine.Outcome{Forwarded: true, Response: behaviour_engine.Response{Status: 200}, HasUser: true, UserHash: behaviour_engine.HashUser(fmt.Sprint("user", i))})
	}
	n := waves(before)
	if n == 0 {
		t.Fatal("no wave: the test shows nothing")
	}
	reload(t, h)
	after := apptest.BehaviourOf(h.Gateway).Engine
	if after == before {
		t.Fatal("the reload replaced no module")
	}
	if got := waves(after); got != n {
		t.Errorf("%d waves after the reload, %d before", got, n)
	}
	if after.Waves24h(config.DetectorRouteWave) != before.Waves24h(config.DetectorRouteWave) || after.Waves24h(config.DetectorRouteWave) == 0 {
		t.Error("the count of the waves is gone")
	}
}

// TestGroupBlocksOverAReload: a reload on one node of a group ends no block of
// the group, and afterwards blocks and releases go both ways as before.
func TestGroupBlocksOverAReload(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	const old, own, others = "203.0.113.80", "203.0.113.81", "203.0.113.82"
	a.Block(old, decisions.IncidentOfRecord("S-OLD"), 15*time.Minute)
	b.H.WaitFor("web-2 took the block", func() bool { return b.Blocked(old) == decisions.IncidentOfRecord("S-OLD") })
	engine := apptest.BehaviourOf(b.H.Gateway).Engine
	reload(t, b.H)
	if apptest.BehaviourOf(b.H.Gateway).Engine == engine {
		t.Fatal("the reload replaced no module")
	}
	if got := b.Blocked(old); got != decisions.IncidentOfRecord("S-OLD") {
		t.Errorf("the block of the group after the reload: %q", got)
	}
	b.Block(own, decisions.IncidentOfRecord("S-OWN"), 15*time.Minute)
	a.H.WaitFor("web-1 took the block of the new config", func() bool { return a.Blocked(own) == decisions.IncidentOfRecord("S-OWN") })
	a.Block(others, decisions.IncidentOfRecord("S-OTHERS"), 15*time.Minute)
	b.H.WaitFor("the new config took a block of web-1", func() bool { return b.Blocked(others) == decisions.IncidentOfRecord("S-OTHERS") })
	b.H.Login()
	b.Release(t, old)
	a.H.WaitFor("web-1 ends the block web-2 released", func() bool { return a.Blocked(old).IsZero() })
}

// TestKeptBlockOverAReload: a long block set after a reload is in schild.db,
// and a restart brings back the ones from before and after the reload. A block
// for a website holds all the time.
func TestKeptBlockOverAReload(t *testing.T) {
	apptest.Parallel(t)
	h := apptest.New(t, apptest.Options{})
	block := func(ip string) {
		t.Helper()
		m, _ := h.Gateway.RunningModules().FindRequired[behaviour.Blocks]()
		if _, ok := m.Set(behaviour.NewBlock{Client: netip.MustParseAddr(ip), By: decisions.Dashboard, NetClass: netclass.Hosting, Duration: 48 * time.Hour, Time: time.Now()}); !ok {
			t.Fatalf("%s is not blocked", ip)
		}
	}
	website := h.Gateway.Websites().Websites[0].ID
	if _, err := apptest.AddWebsiteBlock(t.Context(), h.Gateway, website, "203.0.113.92", "abuse", time.Hour); err != nil {
		t.Fatal(err)
	}
	block("203.0.113.90")
	reload(t, h)
	block("203.0.113.91")
	if got := h.Visit("GET", "/", "203.0.113.92", "", "").StatusCode; got != http.StatusForbidden {
		t.Errorf("the client blocked for the website after the reload: %d", got)
	}
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(h.Dir, "data", "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	rows, err := stored_blocks.NewStoredBlocks(st).List(t.Context())
	_ = st.Close()
	if err != nil || len(rows) != 2 {
		t.Fatalf("%d blocks in schild.db, %v; want 2", len(rows), err)
	}
	again := apptest.New(t, apptest.Options{Dir: h.Dir})
	for _, ip := range []string{"203.0.113.90", "203.0.113.91", "203.0.113.92"} {
		if got := again.Visit("GET", "/", ip, "", "").StatusCode; got != http.StatusForbidden {
			t.Errorf("%s after the restart: %d", ip, got)
		}
	}
}
