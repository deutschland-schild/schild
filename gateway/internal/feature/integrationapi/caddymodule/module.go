// Package caddymodule registers the integration API with Caddy. A build that
// does not import it has no integration API.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	integrationapi "github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/impl"
)

func init() {
	caddy.RegisterModule(new(IntegrationAPIModule))
}

// limits holds the counted calls and changes of each running gateway, by its
// database. They outlive a reload, the rest of the module does not.
var limits = caddy.NewUsagePool()

type counted struct {
	*integrationapi.IntegrationAPIState
}

// Destruct has nothing to close. A caddy.UsagePool takes only values that have it.
func (counted) Destruct() error { return nil }

// IntegrationAPIModule is the Caddy module schild.integrationapi.
type IntegrationAPIModule struct {
	store *store.Store // the key in limits, nil before Build
}

// CaddyModule gives the module its name in the config, schild.integrationapi.
func (*IntegrationAPIModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.integrationapi", New: func() caddy.Module { return new(IntegrationAPIModule) }}
}

// Build makes the integration API of one config. The calls and changes already counted
// come from the config before, so a reload gives nobody a new limit.
func (m *IntegrationAPIModule) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	l, _ := limits.LoadOrStore(c.Store, counted{new(integrationapi.IntegrationAPIState)})
	m.store = c.Store
	return integrationapi.New(c, l.(counted).IntegrationAPIState), nil
}

// Cleanup runs when the config ends or was refused. The last config that gives
// the counts back ends them.
func (m *IntegrationAPIModule) Cleanup() error {
	if m.store == nil {
		return nil
	}
	_, err := limits.Delete(m.store)
	return err
}

var (
	_ modules.SchildServiceFactory = (*IntegrationAPIModule)(nil)
	_ caddy.CleanerUpper           = (*IntegrationAPIModule)(nil)
)
