package caddymodule

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/caddyserver/caddy/v2"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Caddy fills the module from its JSON, with the defaults for what is not set, and the
// core learns the address it has to keep free.
func TestSettingsFromCaddy(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	load := func(raw string) (*AgentAPIServiceFactory, error) {
		m, err := ctx.LoadModuleByID("schild.agentapi", json.RawMessage(raw))
		if err != nil {
			return nil, err
		}
		return m.(*AgentAPIServiceFactory), nil
	}
	for raw, opens := range map[string]bool{`{"log_days": 7}`: true, `{"log_days": 7, "enabled": false}`: false} {
		m, err := load(raw)
		if err != nil {
			t.Fatal(err)
		}
		if m.LogDays != 7 || m.RequestsPerMinute != 120 || m.On() != opens {
			t.Errorf("%s: settings %+v", raw, m.AgentAPIConfig)
		}
		if got, want := m.OwnListener(), (modules.OwnListener{Setting: "agentapi.listen", Address: contractapi.DefaultListen, Opens: opens}); got != want {
			t.Errorf("%s: listener %+v, want %+v", raw, got, want)
		}
	}
	for _, refused := range []string{`{"listen": "10.0.0.1:8789"}`, `{"no_such_key": 1}`} {
		if _, err := load(refused); err == nil {
			t.Errorf("%s was not refused", refused)
		}
	}
}
