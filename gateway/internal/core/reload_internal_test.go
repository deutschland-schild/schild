package core

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
)

type stubFactory struct{}

func (stubFactory) Build(context.Context, modules.SchildCore) (modules.SchildService, error) {
	return nil, nil
}

// TestReloadRefusesChangedModuleSet: a reload that adds or removes a module is refused
// because routes and shared state are collected at startup (RFC-0153).
func TestReloadRefusesChangedModuleSet(t *testing.T) {
	gw := &Gateway{log: slog.New(slog.DiscardHandler), loopsCtx: t.Context()}
	gw.modules.Store(&moduleSet{factories: map[string]modules.SchildServiceFactory{
		"schild.limits":  stubFactory{},
		"schild.storage": stubFactory{},
	}})
	for name, next := range map[string]map[string]modules.SchildServiceFactory{
		"added": {
			"schild.limits":  stubFactory{},
			"schild.storage": stubFactory{},
			"schild.waf":     stubFactory{},
		},
		"removed": {
			"schild.limits": stubFactory{},
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := gw.checkSameModules(next)
			if err == nil || !strings.Contains(err.Error(), "loaded modules") {
				t.Fatalf("checkSameModules(%s) = %v, want error naming loaded modules", name, err)
			}
		})
	}
	if err := gw.checkSameModules(map[string]modules.SchildServiceFactory{
		"schild.limits":  stubFactory{},
		"schild.storage": stubFactory{},
	}); err != nil {
		t.Fatalf("same modules refused: %v", err)
	}
}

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
	if err := change.Apply(t.Context(), nil); err == nil {
		t.Fatal("the config was applied")
	}
	if gw.Websites() != before.Websites || string(gw.ingress.Now().JSON) != string(before.Ingress.JSON) {
		t.Error("the refused Caddyfile is in force")
	}
}

// TestARefusedReloadKeepsOwnSiteBlocks: in stock-Caddy mode (no Caddyfile), a refused
// reload keeps previous per-site waf blocks intact, while an accepted reload applies new ones.
func TestARefusedReloadKeepsOwnSiteBlocks(t *testing.T) {
	ownWith := func(block string) *modules.WebsitesOfConfig {
		w := modules.NewWebsitesOfConfig(websites.Input{Mode: websites.ModeProxy})
		w.Websites = append(w.Websites, websites.Website{ID: "shop", Label: "shop", Protection: websites.Protected, Tracked: true})
		w.SchildBlocks = map[string][]json.RawMessage{"shop": {json.RawMessage(block)}}
		return w
	}
	before := ownWith(`{"waf":{"crs":"detect"}}`)
	next := ownWith(`{"waf":{"crs":"block"}}`)
	gw := &Gateway{log: slog.New(slog.DiscardHandler), loopsCtx: t.Context()}
	gw.modules.Store(&moduleSet{})
	gw.UseWebsites(before)

	refused := &ConfigChange{gw: gw, modules: &moduleSet{checksChangedSettings: []modules.ChecksChangedSettings{refusesChangedSettings{}}}}
	if err := refused.Apply(t.Context(), next); err == nil {
		t.Fatal("refused reload succeeded")
	}
	if gw.Websites() != before {
		t.Fatal("refused reload overwrote websites")
	}

	accepted := &ConfigChange{gw: gw, modules: &moduleSet{takesRequests: modules.NobodyTakesRequests}}
	if err := accepted.Apply(t.Context(), next); err != nil {
		t.Fatalf("accepted reload failed: %v", err)
	}
	if got := string(gw.Websites().SchildBlocks["shop"][0]); got != `{"waf":{"crs":"block"}}` {
		t.Fatalf("SchildBlocks[shop] = %s, want block", got)
	}
}
