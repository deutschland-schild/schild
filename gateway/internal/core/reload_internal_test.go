package core

import (
	"errors"
	"log/slog"
	"testing"

	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// refusesChangedSettings is a module whose settings were changed since the check of the config.
type refusesChangedSettings struct{}

func (refusesChangedSettings) CheckChangedSettings() error { return errors.New("do not fit") }

// TestARefusedReloadKeepsTheCaddyfile: when a module refuses a config at the last moment, the
// websites and the Caddyfile of the config before stay in force too.
func TestARefusedReloadKeepsTheCaddyfile(t *testing.T) {
	caddyfile := func(json string) *caddy_config.CheckedCaddyfile {
		return &caddy_config.CheckedCaddyfile{Ingress: &caddy_config.Ingress{JSON: []byte(json)},
			Websites: modules.NewWebsitesOfConfig(websites.Input{Mode: websites.ModeProxy})}
	}
	before, next := caddyfile(`{"before": 1}`), caddyfile(`{"next": 1}`)
	gw := &Gateway{log: slog.New(slog.DiscardHandler), loopsCtx: t.Context()}
	gw.modules.Store(&moduleSet{})
	gw.putInForce(before)
	change := &ConfigChange{gw: gw, next: next, modules: &moduleSet{checksChangedSettings: []modules.ChecksChangedSettings{refusesChangedSettings{}}}}
	if err := change.Apply(t.Context()); err == nil {
		t.Fatal("the config was applied")
	}
	if gw.Websites() != before.Websites || string(gw.ingress.Now().JSON) != string(before.Ingress.JSON) {
		t.Error("the refused Caddyfile is in force")
	}
}
