//go:build !release

package caddyplugin

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core"
)

func init() { caddy.RegisterModule(duringLoad{}) }

// duringLoad is a Caddy app that runs whileLoading when Caddy starts the apps
// of a config: after the module schild checked it, before the whole config
// runs. A test does there what overlaps with a load.
type duringLoad struct{}

var (
	whileLoading func()
	refuseLoad   error // of Start, after whileLoading
)

func (duringLoad) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild_test_during_load", New: func() caddy.Module { return new(duringLoad) }}
}

func (duringLoad) Start() error {
	if whileLoading != nil {
		whileLoading()
	}
	return refuseLoad
}

func (duringLoad) Stop() error { return nil }

// loadWith loads cfg and runs f while it loads.
func loadWith(t *testing.T, cfg []byte, f func()) error {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(cfg, &m); err != nil {
		t.Fatal(err)
	}
	m["apps"].(map[string]any)["schild_test_during_load"] = map[string]any{}
	cfg, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	whileLoading = f
	defer func() { whileLoading = nil }()
	return caddy.Load(cfg, true)
}

// refusedWith is loadWith for a load that fails after f.
func refusedWith(t *testing.T, cfg []byte, f func()) {
	t.Helper()
	refuseLoad = errors.New("refused by the test")
	defer func() { refuseLoad = nil }()
	if err := loadWith(t, cfg, f); err == nil || !strings.Contains(err.Error(), refuseLoad.Error()) {
		t.Fatalf("a load that has to fail: %v", err)
	}
}

// aroundLoads runs before and after around each load of a route, for the
// gateways that start from now on: what another load does before the route
// gets its turn, and right after it.
func aroundLoads(t *testing.T, before, after func()) {
	t.Helper()
	core.TestOptions = func(o *core.Options) {
		load := o.Load
		o.Load = func(cfg []byte) error {
			before()
			defer after()
			return load(cfg)
		}
	}
	t.Cleanup(func() { core.TestOptions = nil })
}

// TestRouteKeepsNewerSettings: a reload changes the settings while a route waits to be
// loaded. The load would bring back the ones from before, so it is refused, and the next
// try takes the settings that run.
func TestRouteKeepsNewerSettings(t *testing.T) {
	var s *ingressSite
	aroundLoads(t, func() {
		withoutWaitingPage(t, s.yaml)
		if err := s.reload(); err != nil {
			t.Error(err)
		}
	}, func() {})
	s = startIngress(t, "a.example.test")
	if err := s.putRoute(t.Context(), s.route("b.example.test")); err == nil || !strings.Contains(err.Error(), "the settings of the modules changed") {
		t.Fatalf("a route with older settings: %v", err)
	}
	if err := s.putRoute(t.Context(), s.route("b.example.test")); err != nil {
		t.Fatal(err)
	}
	s.serves("a.example.test", "b.example.test")
	if gateIn(s.app).WaitingPage() {
		t.Fatal("the route took the reload back")
	}
}

// TestRouteSeesTheReloadItWaitedFor: a route that is set while a reload runs
// goes behind the Caddyfile the reload puts in force.
func TestRouteSeesTheReloadItWaitedFor(t *testing.T) {
	s := startIngress(t, "a.example.test")
	s.write(s.caddyfile, s.text("a.example.test", "b.example.test"))
	cfg, err := s.adapt()
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan error, 1)
	err = loadWith(t, cfg, func() {
		go func() { got <- s.putRoute(t.Context(), s.route("c.example.test")) }()
		time.Sleep(500 * time.Millisecond) // the call gets as far as it can
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-got; err != nil {
		t.Fatalf("the route: %v", err)
	}
	s.serves("a.example.test", "b.example.test", "c.example.test")
}

// TestReloadWithOlderRoutesRefused: `schild reload` reads the Caddyfile and the
// routes in its own process. When a route is set before the config arrives, the
// reload is refused, from the moment Caddy runs the route: also before
// schild.db has it.
func TestReloadWithOlderRoutesRefused(t *testing.T) {
	var s *ingressSite
	var older []byte
	refused := func() {
		t.Helper()
		if err := caddy.Load(older, true); err == nil || !strings.Contains(err.Error(), "the site blocks of the module schild.dynamic_routes changed") {
			t.Errorf("a reload with older routes: %v", err)
		}
	}
	aroundLoads(t, func() {}, func() { refused() })
	s = startIngress(t, "a.example.test")
	var err error
	if older, err = s.adapt(); err != nil {
		t.Fatal(err)
	}
	if err := s.putRoute(t.Context(), s.route("b.example.test")); err != nil {
		t.Fatal(err)
	}
	refused()
	s.serves("a.example.test", "b.example.test")
	if err := s.reload(); err != nil {
		t.Fatalf("a reload that reads the routes of now: %v", err)
	}
	s.serves("a.example.test", "b.example.test")
}

// TestReloadOfAnOlderCaddyfileRefused: the file changes after `schild reload`
// read it. The reload is refused.
func TestReloadOfAnOlderCaddyfileRefused(t *testing.T) {
	s := startIngress(t, "a.example.test")
	older, err := s.adapt()
	if err != nil {
		t.Fatal(err)
	}
	s.write(s.caddyfile, s.text("a.example.test", "b.example.test"))
	if err := caddy.Load(older, true); err == nil || !strings.Contains(err.Error(), "another Caddyfile") {
		t.Fatalf("a reload with an older Caddyfile: %v", err)
	}
	s.serves("a.example.test")
}
