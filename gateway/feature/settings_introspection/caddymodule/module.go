// Package caddymodule registers the page of the settings with Caddy, as schild.settings_introspection.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/feature/settings_introspection/internal"
)

func init() {
	caddy.RegisterModule(new(SettingsIntrospectionServiceFactory))
}

var otherGateways = state_pool.New[*internal.OtherGateways]()

// SettingsIntrospectionServiceFactory is the Caddy module schild.settings_introspection. It has no
// settings of its own.
type SettingsIntrospectionServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.settings_introspection.
func (*SettingsIntrospectionServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.settings_introspection", New: func() caddy.Module { return new(SettingsIntrospectionServiceFactory) }}
}

func (*SettingsIntrospectionServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return internal.NewSettingsIntrospectionService(c, listModule, otherGateways.Take(c, internal.NewOtherGateways)), nil
}

var _ modules.SchildServiceFactory = (*SettingsIntrospectionServiceFactory)(nil)
