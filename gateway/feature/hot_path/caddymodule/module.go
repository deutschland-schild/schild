// Package caddymodule registers the hot path with Caddy, as schild.hot_path, and brings it
// into Caddy: the handler http.handlers.schild with its Caddyfile directive, and the
// wrapper around the listeners of every server.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/config"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/internal"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_of_config"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

func init() {
	caddy.RegisterModule(new(HotPathServiceFactory))
}

var hotPathStates = state_pool.New[*internal.HotPathState]()

// HotPathServiceFactory is the Caddy module schild.hot_path. Caddy makes one for every
// config and fills in its settings, and Build makes the HotPathService that runs.
type HotPathServiceFactory struct {
	// The settings: Caddy fills the fields from the JSON of the module, by their
	// json tags. An unknown key is refused.
	config.HotPathConfig
}

// CaddyModule gives the module its name in the config, schild.hot_path.
func (*HotPathServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.hot_path", New: func() caddy.Module { return new(HotPathServiceFactory) }}
}

func (m *HotPathServiceFactory) Provision(caddy.Context) error {
	m.SetDefaults()
	return nil
}

func (m *HotPathServiceFactory) Validate() error { return m.Check() }

// StartOnlyChanges are the limits: the requests that run are counted against them.
func (m *HotPathServiceFactory) StartOnlyChanges(running modules.SchildServiceFactory) []string {
	before, ok := running.(*HotPathServiceFactory)
	if !ok {
		before = new(HotPathServiceFactory)
		before.SetDefaults()
	}
	return before.ChangedLimits(&m.HotPathConfig)
}

// TempSpaceBytes is for the disk budget, which counts before anything is built.
func (m *HotPathServiceFactory) TempSpaceBytes() int64 { return m.Body.MaxInFlightBytes }

// BodyLimit is for a command that has no gateway to ask.
func (m *HotPathServiceFactory) BodyLimit() int64 { return m.RequestBodyLimitBytes }

// Build takes over the gate and the open connections of the config before.
func (m *HotPathServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	resolver, err := internal.NewResolver(c)
	if err != nil {
		return nil, err
	}
	if c.OwnSites && !c.NoListeners {
		resolver = clientip.NewOfServer(clientOfCaddy(c.Log))
	}
	state := hotPathStates.Take(c, func() *internal.HotPathState { return internal.NewHotPathState(c, m.HotPathConfig, resolver) })
	return internal.NewHotPathService(m.HotPathConfig, state, resolver), nil
}

func (m *HotPathServiceFactory) ChangeCaddyConfig(next map[string]any, _ modules.CaddyConfigFor) error {
	internal.ChangeCaddyConfig(next, m.HotPathConfig)
	return nil
}

func (m *HotPathServiceFactory) CheckCaddyConfig(next, running []byte, _ modules.CaddyConfigFor) ([]string, error) {
	return internal.CheckCaddyConfig(next, running, m.HotPathConfig)
}

// serviceOf is the hot path of the gateway g, nil when its start failed. Ask it after
// g.Started only.
func serviceOf(g *gateway_of_config.Gateway) *internal.HotPathService {
	service, _ := g.HotPath.(*internal.HotPathService)
	return service
}

var (
	_ modules.SchildServiceFactory = (*HotPathServiceFactory)(nil)
	_ modules.ChangesCaddyConfig   = (*HotPathServiceFactory)(nil)
	_ modules.ChecksCaddyConfig    = (*HotPathServiceFactory)(nil)
	_ modules.HasStartOnlySettings = (*HotPathServiceFactory)(nil)
	_ hot_path.PlansTempSpace      = (*HotPathServiceFactory)(nil)
	_ hot_path.LimitsBodies        = (*HotPathServiceFactory)(nil)
	_ caddy.Provisioner            = (*HotPathServiceFactory)(nil)
	_ caddy.Validator              = (*HotPathServiceFactory)(nil)
)
