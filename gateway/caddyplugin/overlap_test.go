package caddyplugin

import (
	"encoding/json"
	"testing"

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

// beforeLoads runs f before a host command of the gateways that start from
// now on gives its config to Caddy, as if the command waited for another load.
func beforeLoads(t *testing.T, f func()) {
	t.Helper()
	app.TestOptions = func(o *app.Options) {
		load := o.Load
		o.Load = func(cfg []byte) error { f(); return load(cfg) }
	}
	t.Cleanup(func() { app.TestOptions = nil })
}

// TestCommandKeepsNewerSettings: a reload changes schild.yaml while a command
// waits to load its Caddyfile. The load takes the settings that run.
func TestCommandKeepsNewerSettings(t *testing.T) {
	var s *ingressSite
	beforeLoads(t, func() {
		appendTo(t, s.yaml, "waiting_page: {enabled: false}\n")
		if err := s.reload(); err != nil {
			t.Error(err)
		}
	})
	s = startIngress(t, "a.example.test")
	if _, err := s.app.LoadIngress([]byte(s.text("a.example.test", "b.example.test")), false); err != nil {
		t.Fatal(err)
	}
	s.serves("a.example.test", "b.example.test")
	if s.app.Config().WaitingPage.On() {
		t.Fatal("the command took the reload of schild.yaml back")
	}
}
