//go:build !release

package core

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// The tests that run whole gateways lie in packages of their own, core/test and
// feature/<name>/test. This is what they need of a Gateway and nobody else may use: a release build does not have it.

// Core is what the modules of the config that runs got from the core.
func (gw *Gateway) Core() modules.SchildCore { return gw.core() }

// GatewayOf is the gateway a module got c from.
func GatewayOf(c modules.SchildCore) *Gateway { return c.Caddyfile.(runningCaddyfile).gw }

// SettingsLeft names the websites that next no longer has and that still have settings.
func (gw *Gateway) SettingsLeft(next *modules.WebsitesOfConfig) []string {
	return gw.settingsLeft(gw.Websites(), next)
}

// IngressInForce is what this gateway runs: the config, the Caddyfile and the
// site blocks of the dynamic routes behind it.
func (gw *Gateway) IngressInForce() (cfgJSON, text []byte, additional string) {
	n := gw.ingress.Now()
	return n.JSON, n.Text, n.SiteBlocksOfModules["schild.dynamic_routes"]
}

// StartLoop starts a loop of the gateway itself.
func (gw *Gateway) StartLoop(name string, f func(context.Context)) {
	gw.loops.Start(gw.loopsCtx, name, f)
}
