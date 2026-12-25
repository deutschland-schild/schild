// Package caddymodule registers the storage with Caddy, as schild.storage.
package caddymodule

import (
	"context"
	"reflect"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/impl"
)

func init() {
	caddy.RegisterModule(new(StorageServiceFactory))
}

var storageStates = state_pool.New[*impl.StorageState]()

// StorageServiceFactory is the Caddy module schild.storage. Caddy makes one for every
// config and fills in its settings, and Build makes the StorageService that runs.
type StorageServiceFactory struct {
	config.StorageConfig
}

// CaddyModule gives the module its name in the config, schild.storage.
func (*StorageServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.storage", New: func() caddy.Module { return new(StorageServiceFactory) }}
}

func (m *StorageServiceFactory) Provision(caddy.Context) error {
	m.SetDefaults()
	return nil
}

func (m *StorageServiceFactory) Validate() error { return m.Check() }

// StartOnlyChanges are the days that bound the single requests of the monitoring as well: it
// deletes the older ones when it starts.
func (m *StorageServiceFactory) StartOnlyChanges(running modules.SchildServiceFactory) []string {
	before := new(StorageServiceFactory)
	if r, ok := running.(*StorageServiceFactory); ok {
		before = r
	}
	var changed []string
	if !reflect.DeepEqual(m.Retention.RawIPDays, before.Retention.RawIPDays) {
		changed = append(changed, "storage.retention.raw_ip_days")
	}
	if !reflect.DeepEqual(m.Retention.EventsDays, before.Retention.EventsDays) {
		changed = append(changed, "storage.retention.events_days")
	}
	return changed
}

// Build opens schild.db for the first config of a gateway, and upgrades it.
func (m *StorageServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state, err := storageStates.TakeOrLoad(c, func() (*impl.StorageState, error) { return impl.OpenStorageState(c) })
	if err != nil {
		return nil, err
	}
	return impl.NewStorageService(m.StorageConfig, state), nil
}

// PreflightChecks are those of `schild preflight`.
func (*StorageServiceFactory) PreflightChecks() preflight.Checks { return impl.PreflightChecks() }

var (
	_ modules.SchildServiceFactory      = (*StorageServiceFactory)(nil)
	_ modules.HasStartOnlySettings      = (*StorageServiceFactory)(nil)
	_ caddy.Provisioner                 = (*StorageServiceFactory)(nil)
	_ caddy.Validator                   = (*StorageServiceFactory)(nil)
	_ preflight.ProvidesPreflightChecks = (*StorageServiceFactory)(nil)
)
