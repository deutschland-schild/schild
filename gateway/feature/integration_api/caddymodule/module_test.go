package caddymodule

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/core/modules"
)

// Caddy fills the module from its JSON, with the defaults for what is not set, and the
// core learns the address it has to keep free.
func TestSettingsFromCaddy(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	load := func(raw string) (*IntegrationAPIServiceFactory, error) {
		m, err := ctx.LoadModuleByID("schild.integration_api", json.RawMessage(raw))
		if err != nil {
			return nil, err
		}
		return m.(*IntegrationAPIServiceFactory), nil
	}
	m, err := load(`{"enabled": true, "writes_per_hour_per_website": 7}`)
	if err != nil {
		t.Fatal(err)
	}
	if m.WritesPerHourPerWebsite != 7 || m.Listen != "127.0.0.1:8790" {
		t.Errorf("settings %+v", m.IntegrationAPIConfig)
	}
	if got, want := m.OwnListener(), (modules.OwnListener{Setting: "integration_api.listen", Address: "127.0.0.1:8790", Opens: true}); got != want {
		t.Errorf("listener %+v, want %+v", got, want)
	}
	if m, err = load(`{}`); err != nil {
		t.Fatal(err)
	}
	if got := m.OwnListener(); m.Enabled || got != (modules.OwnListener{}) {
		t.Errorf("without settings: enabled %v, listener %+v", m.Enabled, got)
	}
	for _, refused := range []string{`{"enabled": true, "listen": "0.0.0.0:8790"}`, `{"no_such_key": 1}`} {
		if _, err := load(refused); err == nil {
			t.Errorf("%s was not refused", refused)
		}
	}
}
