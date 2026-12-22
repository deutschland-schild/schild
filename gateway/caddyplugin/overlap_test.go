package caddyplugin

import (
	"encoding/json"
	"testing"

	"github.com/caddyserver/caddy/v2"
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
