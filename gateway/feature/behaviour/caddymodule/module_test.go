package caddymodule

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract/config"
)

// Caddy fills the module from its JSON, with the defaults for what is not set.
func TestSettingsFromCaddy(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	load := func(raw string) (*BehaviourServiceFactory, error) {
		m, err := ctx.LoadModuleByID("schild.behaviour", json.RawMessage(raw))
		if err != nil {
			return nil, err
		}
		return m.(*BehaviourServiceFactory), nil
	}
	m, err := load(`{"presets": ["wordpress"], "scenarios": {"path_probing": {"mode": "off"}}}`)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Presets) != 1 || m.Scenarios.PathProbing.Mode != config.BehaviourOff || m.Scenarios.WAFRepeat.Mode != config.ScenarioRecommended[config.ScenarioWAFRepeat] {
		t.Errorf("settings %+v", m.BehaviourConfig)
	}
	for _, refused := range []string{`{"scenarios": {"path_probing": {"mode": "ban"}}}`, `{"no_such_key": 1}`} {
		if _, err := load(refused); err == nil {
			t.Errorf("%s was not refused", refused)
		}
	}
}
