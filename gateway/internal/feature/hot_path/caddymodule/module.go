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
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/for_caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl"
)

func init() {
	caddy.RegisterModule(new(HotPathServiceFactory))
}

var hotPathStates = state_pool.New[*impl.HotPathState]()

// HotPathServiceFactory is the Caddy module schild.hot_path. Caddy makes one for every
// config, and Build makes the HotPathService that runs. It has no settings of its own:
// they lie in schild.yaml.
type HotPathServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.hot_path.
func (*HotPathServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.hot_path", New: func() caddy.Module { return new(HotPathServiceFactory) }}
}

// Build takes over the gate and the open connections of the config before.
func (*HotPathServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state, err := hotPathStates.TakeOrLoad(c, func() (*impl.HotPathState, error) { return impl.NewHotPathState(c) })
	if err != nil {
		return nil, err
	}
	return impl.NewHotPathService(state), nil
}

// ChangeCaddyConfig hardens every server, keeps open WebSockets over a reload and makes every
// stop end. The answers of a website behind upstream.url keep Server and Via.
func (*HotPathServiceFactory) ChangeCaddyConfig(next map[string]any, of modules.CaddyConfigFor) error {
	for_caddy_config.HardenServers(next, hidesServerHeaders(of))
	for_caddy_config.KeepStreams(next)
	for_caddy_config.BoundStop(next)
	return nil
}

func hidesServerHeaders(of modules.CaddyConfigFor) bool {
	return of.Site.CaddyIngress() && !of.Site.Ingress.ExposeServerHeaders
}

// CheckCaddyConfig refuses a config that lets a request reach a backend without schild.
func (*HotPathServiceFactory) CheckCaddyConfig(next, running []byte, of modules.CaddyConfigFor) ([]string, error) {
	if err := for_caddy_config.CheckHardenedServers(next, hidesServerHeaders(of)); err != nil {
		return nil, err
	}
	if !of.Site.CaddyIngress() {
		found, err := for_caddy_config.CheckConfig(next)
		if err != nil {
			return nil, err
		}
		return nil, found.Err()
	}
	found, err := for_caddy_config.CheckConfig(next)
	if err != nil {
		return nil, err
	}
	if running != nil {
		// The command has printed the warnings: they are about the Caddyfile alone.
		return nil, found.Err()
	}
	if w := for_caddy_config.TrustedProxiesWarning(next, of.Site.Ingress.TrustedProxies); w != "" {
		found.Warnings = append(found.Warnings, w)
	}
	return found.Warnings, found.Err()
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
)
