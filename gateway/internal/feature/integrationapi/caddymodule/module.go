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

type counted struct{ *integrationapi.Limits }

// Destruct implements caddy.Destructor.
func (counted) Destruct() error { return nil }

// IntegrationAPIModule is the Caddy module schild.integrationapi.
type IntegrationAPIModule struct {
	store *store.Store // the key in limits, nil before New
}

// CaddyModule implements caddy.Module.
func (*IntegrationAPIModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.integrationapi", New: func() caddy.Module { return new(IntegrationAPIModule) }}
}

// New implements modules.Module.
func (m *IntegrationAPIModule) New(_ context.Context, c modules.Core) (modules.Running, error) {
	l, _ := limits.LoadOrStore(c.Store, counted{new(integrationapi.Limits)})
	m.store = c.Store
	return integrationapi.New(c, l.(counted).Limits), nil
}

// Cleanup implements caddy.CleanerUpper.
func (m *IntegrationAPIModule) Cleanup() error {
	if m.store == nil {
		return nil
	}
	_, err := limits.Delete(m.store)
	return err
}

var (
	_ modules.Module     = (*IntegrationAPIModule)(nil)
	_ caddy.CleanerUpper = (*IntegrationAPIModule)(nil)
)
