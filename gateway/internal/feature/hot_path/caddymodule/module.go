// Package caddymodule registers the hot path with Caddy, as schild.hot_path, and brings it
// into Caddy: the handler http.handlers.schild with its Caddyfile directive, and the
// wrapper around the listeners of every server.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_of_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

func init() {
	caddy.RegisterModule(new(HotPathServiceFactory))
}

var hotPathStates = state_pool.New[*impl.HotPathState]()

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
	resolver, err := impl.NewResolver(c)
	if err != nil {
		return nil, err
	}
	if c.OwnSites && !c.NoListeners {
		resolver = clientip.NewOfServer(clientOfCaddy(c.Log))
	}
	state := hotPathStates.Take(c, func() *impl.HotPathState { return impl.NewHotPathState(c, m.HotPathConfig, resolver) })
	return impl.NewHotPathService(m.HotPathConfig, state, resolver), nil
}

func (m *HotPathServiceFactory) ChangeCaddyConfig(next map[string]any, _ modules.CaddyConfigFor) error {
	impl.ChangeCaddyConfig(next, m.HotPathConfig)
	return nil
}

func (m *HotPathServiceFactory) CheckCaddyConfig(next, running []byte, _ modules.CaddyConfigFor) ([]string, error) {
	return impl.CheckCaddyConfig(next, running, m.HotPathConfig)
}

// serviceOf is the hot path of the gateway g, nil when its start failed. Ask it after
// g.Started only.
func serviceOf(g *gateway_of_config.Gateway) *impl.HotPathService {
	service, _ := g.HotPath.(*impl.HotPathService)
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
