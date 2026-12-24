// Package caddymodule registers the storage with Caddy, as schild.storage.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/for_preflight"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/impl"
)

func init() {
	caddy.RegisterModule(new(StorageServiceFactory))
}

var storageStates = state_pool.New[*impl.StorageState]()

// StorageServiceFactory is the Caddy module schild.storage. Caddy makes one for every
// config, and Build makes the StorageService that runs. It has no settings of its own:
// where the data lies and how long it is kept stands in schild.yaml (storage, retention).
type StorageServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.storage.
func (*StorageServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.storage", New: func() caddy.Module { return new(StorageServiceFactory) }}
}

// Build opens schild.db for the first config of a gateway, and upgrades it.
func (*StorageServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state, err := storageStates.TakeOrLoad(c, func() (*impl.StorageState, error) { return impl.OpenStorageState(c) })
	if err != nil {
		return nil, err
	}
	return impl.NewStorageService(state), nil
}

// PreflightChecks are those of `schild preflight`.
func (*StorageServiceFactory) PreflightChecks() preflight.Checks { return for_preflight.Checks() }

var (
	_ modules.SchildServiceFactory = (*StorageServiceFactory)(nil)
	_ preflight.HasPreflightChecks = (*StorageServiceFactory)(nil)
)
