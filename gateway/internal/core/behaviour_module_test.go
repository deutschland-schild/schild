//go:build !release

package core_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/caddyplugin"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
)

const (
	noBehaviour  = "schild.behaviour"
	behaviourOff = "behaviour:\n  preset_limits: off\n  scenarios: {login_bruteforce: {mode: off}, credential_stuffing: {mode: off}, path_probing: {mode: off}, aggressive_crawl: {mode: off}, waf_repeat: {mode: off}}\n" +
		"  distributed: {detectors: {route_wave: {mode: off}, account_wave: {mode: off}, shape_wave: {mode: off}, fingerprint_cluster: {mode: off}, inconsistency: {mode: off}}}\n"
)

// reload loads schild.yaml of h with more settings behind it.
func reload(t *testing.T, h *apptest.Harness, more string) {
	t.Helper()
	path, text := siteFile(t, h)
	change, err := h.Gateway.CheckLoad(t.Context(), path, []byte(text+more), nil, false, apptest.LoadModulesWith(t, caddyplugin.Modules(), h.AllModuleSettings()))
	if err != nil {
		t.Fatal(err)
	}
	if err := change.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// TestBehaviourNeedsTheModule: a build without schild.behaviour does not start
// with behaviour rules or rate limits on, as they are unless schild.yaml says
// otherwise, nor with a block for a website in schild.db.
func TestBehaviourNeedsTheModule(t *testing.T) {
	h := apptest.New(t, apptest.Options{Without: noBehaviour, NewFails: true})
	for _, want := range []string{"behaviour.preset_limits", "behaviour.scenarios.path_probing.mode", "behaviour.distributed.detectors.route_wave.mode", noBehaviour} {
		if h.NewErr == nil || !strings.Contains(h.NewErr.Error(), want) {
			t.Errorf("%v, want an error that names %s", h.NewErr, want)
		}
	}
	for until, refused := range map[time.Duration]bool{time.Hour: true, -time.Hour: false} {
		h := apptest.New(t, apptest.Options{Extra: behaviourOff})
		raw, err := json.Marshal([]behaviour.WebsiteBlock{{Website: "shop", IP: "203.0.113.5", Until: time.Now().Add(until)}})
		if err != nil {
			t.Fatal(err)
		}
		if err := h.Gateway.Store.Put(t.Context(), "website_blocks_v1", raw); err != nil {
			t.Fatal(err)
		}
		if err := h.Stop(); err != nil {
			t.Fatal(err)
		}
		again := apptest.New(t, apptest.Options{Dir: h.Dir, Without: noBehaviour, Extra: behaviourOff, NewFails: refused})
		if refused && (!strings.Contains(again.NewErr.Error(), "shop") || !strings.Contains(again.NewErr.Error(), noBehaviour)) {
			t.Errorf("%v, want an error that names the website and the module", again.NewErr)
		}
	}
}

// TestGatewayWithoutBehaviour: with all of it off a build without the module
// serves the website, and nobody can switch on what nothing would apply.
func TestGatewayWithoutBehaviour(t *testing.T) {
	core.Parallel(t)
	h := apptest.New(t, apptest.Options{Without: noBehaviour, Extra: behaviourOff})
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
	// The group writes its settings the same way.
	_, limit := h.Gateway.SetDashboardLimits(t.Context(), []config.RateLimit{{ID: "form", Route: "/form", Limit: 5, Burst: 5, Per: "1m", Mode: config.BehaviourBlock}})
	_, scenario := h.Gateway.ApplyBehaviour(t.Context(), map[string]string{config.ScenarioPathProbing: config.BehaviourBlock}, nil, nil)
	for _, err := range []error{limit, scenario} {
		if err == nil || !strings.Contains(err.Error(), noBehaviour) {
			t.Errorf("a rule switched on without the module: %v", err)
		}
	}
	if on := h.Gateway.Config().Behaviour; on.Scenarios.PathProbing.Mode != config.BehaviourOff || len(on.RateLimits) != 0 {
		t.Errorf("a refused change is in the settings: %+v", on)
	}
}

// TestAWaveOutlivesAReload: a distributed attack that is answered with a tight
// limit is still answered after a reload.
func TestAWaveOutlivesAReload(t *testing.T) {
	core.Parallel(t)
	h := apptest.New(t, apptest.Options{Extra: "behaviour: {presets: [wordpress], distributed: {detectors: {route_wave: {mode: respond}}}}\n"})
	if err := h.Gateway.SetInstalledAt(t.Context(), time.Now().Add(-30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	before := h.Gateway.Engine()
	login := func(i int) *behaviour_engine.Request {
		return &behaviour_engine.Request{Time: time.Now(), IP: netip.MustParseAddr(fmt.Sprintf("198.18.%d.%d", i/250, i%250+1)),
			Client: events.Client{Geo: events.Geo{Country: "DE", NetClass: "hosting"}}, Host: "shop.example", Method: "POST", Path: "/wp-login.php",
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
	reload(t, h, "waiting_page: {enabled: false}\n")
	after := h.Gateway.Engine()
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
	core.Parallel(t)
	a, b := pair(t)
	const old, own, others = "203.0.113.80", "203.0.113.81", "203.0.113.82"
	a.block(old, "S-OLD", 15*time.Minute)
	b.h.WaitFor("web-2 took the block", func() bool { return b.blocked(old) == "S-OLD" })
	engine := b.h.Gateway.Engine()
	reload(t, b.h, "waiting_page: {enabled: false}\n")
	if b.h.Gateway.Engine() == engine {
		t.Fatal("the reload replaced no module")
	}
	if got := b.blocked(old); got != "S-OLD" {
		t.Errorf("the block of the group after the reload: %q", got)
	}
	b.block(own, "S-OWN", 15*time.Minute)
	a.h.WaitFor("web-1 took the block of the new config", func() bool { return a.blocked(own) == "S-OWN" })
	a.block(others, "S-OTHERS", 15*time.Minute)
	b.h.WaitFor("the new config took a block of web-1", func() bool { return b.blocked(others) == "S-OTHERS" })
	b.h.Login()
	b.release(t, old)
	a.h.WaitFor("web-1 ends the block web-2 released", func() bool { return a.blocked(old) == "" })
}

// TestKeptBlockOverAReload: a long block set after a reload is in schild.db,
// and a restart brings back the ones from before and after the reload. A block
// for a website holds all the time.
func TestKeptBlockOverAReload(t *testing.T) {
	core.Parallel(t)
	h := apptest.New(t, apptest.Options{})
	block := func(ip string) {
		t.Helper()
		m, _, _ := modules.Find[behaviour.Blocks](modules.SchildCore{Services: h.Gateway.RunningModules})
		if _, ok := m.Set(behaviour.NewBlock{Client: netip.MustParseAddr(ip), By: behaviour.BlockByHand, NetClass: "hosting", Duration: 48 * time.Hour, Time: time.Now()}); !ok {
			t.Fatalf("%s is not blocked", ip)
		}
	}
	website := h.Gateway.Sites.View().Websites()[0].ID
	if _, err := h.Gateway.AddWebsiteBlock(t.Context(), website, "203.0.113.92", "abuse", time.Hour); err != nil {
		t.Fatal(err)
	}
	block("203.0.113.90")
	reload(t, h, "waiting_page: {enabled: false}\n")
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
	rows, err := st.ListBlocks(t.Context())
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
