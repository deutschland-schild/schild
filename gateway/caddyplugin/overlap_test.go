package caddyplugin

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/app"
)

func init() { caddy.RegisterModule(duringLoad{}) }

// duringLoad is a Caddy app that runs whileLoading when Caddy starts the apps
// of a config: after the module schild checked it, before the whole config
// runs. A test does there what overlaps with a load.
type duringLoad struct{}

var whileLoading func()

func (duringLoad) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild_test_during_load", New: func() caddy.Module { return new(duringLoad) }}
}

func (duringLoad) Start() error {
	if whileLoading != nil {
		whileLoading()
	}
	return nil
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

// aroundLoads runs before and after around each load of a host command, for the
// gateways that start from now on: what another load does before the command
// gets its turn, and right after it.
func aroundLoads(t *testing.T, before, after func()) {
	t.Helper()
	app.TestOptions = func(o *app.Options) {
		load := o.Load
		o.Load = func(cfg []byte) error {
			before()
			defer after()
			return load(cfg)
		}
	}
	t.Cleanup(func() { app.TestOptions = nil })
}

// TestCommandKeepsNewerSettings: a reload changes schild.yaml while a command
// waits to load its Caddyfile. The load takes the settings that run.
func TestCommandKeepsNewerSettings(t *testing.T) {
	var s *ingressSite
	aroundLoads(t, func() {
		appendTo(t, s.yaml, "waiting_page: {enabled: false}\n")
		if err := s.reload(); err != nil {
			t.Error(err)
		}
	}, func() {})
	s = startIngress(t, "a.example.test")
	if _, err := s.app.LoadIngress([]byte(s.text("a.example.test", "b.example.test")), false); err != nil {
		t.Fatal(err)
	}
	s.serves("a.example.test", "b.example.test")
	if s.app.Config().WaitingPage.On() {
		t.Fatal("the command took the reload of schild.yaml back")
	}
}

// TestCommandSeesTheReloadItWaitedFor: a command that starts while a reload
// runs compares its Caddyfile with the one the reload puts in force.
func TestCommandSeesTheReloadItWaitedFor(t *testing.T) {
	s := startIngress(t, "a.example.test")
	one := s.text("a.example.test")
	s.write(s.caddyfile, s.text("a.example.test", "b.example.test"))
	cfg, err := s.adapt()
	if err != nil {
		t.Fatal(err)
	}
	type answer struct {
		res app.IngressReload
		err error
	}
	got := make(chan answer, 1)
	err = loadWith(t, cfg, func() {
		go func() {
			res, err := s.app.LoadIngress([]byte(one), false)
			got <- answer{res, err}
		}()
		time.Sleep(500 * time.Millisecond) // the command gets as far as it can
	})
	if err != nil {
		t.Fatal(err)
	}
	a := <-got
	if a.err != nil || a.res.Unchanged {
		t.Fatalf("the command: %+v, %v", a.res, a.err)
	}
	s.serves("a.example.test")
	if _, body := doHost(t, "b.example.test", s.addr, "/", ""); body == "app ok" {
		t.Fatal("Caddy still serves the website the command took away")
	}
}

// TestReloadOfAnOlderCaddyfileRefused: `schild reload` reads the Caddyfile in
// its own process. When a command puts another one in force before the config
// arrives, the reload is refused, from the moment Caddy runs that one.
func TestReloadOfAnOlderCaddyfileRefused(t *testing.T) {
	var s *ingressSite
	var older []byte
	refused := func() {
		t.Helper()
		if err := caddy.Load(older, true); err == nil || !strings.Contains(err.Error(), "another Caddyfile") {
			t.Errorf("a reload with an older Caddyfile: %v", err)
		}
	}
	aroundLoads(t, func() {}, func() { refused() })
	s = startIngress(t, "a.example.test")
	var err error
	if older, err = s.adapt(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.app.LoadIngress([]byte(s.text("a.example.test", "b.example.test")), false); err != nil {
		t.Fatal(err)
	}
	refused()
	s.serves("a.example.test", "b.example.test")
	if err := s.reload(); err != nil {
		t.Fatalf("a reload that reads the Caddyfile in force: %v", err)
	}
	s.serves("a.example.test", "b.example.test")
}
