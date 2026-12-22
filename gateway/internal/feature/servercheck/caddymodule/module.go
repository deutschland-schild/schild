// Package caddymodule registers the server check with Caddy. A build that does
// not import it shows no servers and takes no reports of schild-agent.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck"
)

func init() {
	caddy.RegisterModule(new(ServerCheckModule))
}

// usages holds the used limits of the agent listener of each running gateway,
// by its database. They outlive a reload, the rest of the module does not.
var usages = caddy.NewUsagePool()

type usage struct{ *servercheck.ServerCheckState }

// Destruct has nothing to close. A caddy.UsagePool takes only values that have it.
func (usage) Destruct() error { return nil }

type ServerCheckModule struct {
	store *store.Store // the key in usages, nil before Build
}

// CaddyModule gives the module its name in the config, schild.servercheck.
func (*ServerCheckModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.servercheck", New: func() caddy.Module { return new(ServerCheckModule) }}
}

// Build makes the server check of one config. The used limits of the agent listener
// come from the config before, so a reload gives nobody new ones.
func (m *ServerCheckModule) Build(ctx context.Context, c modules.SchildCore) (modules.SchildService, error) {
	u, _ := usages.LoadOrStore(c.Store, usage{servercheck.NewServerCheckState(servercheck.DefaultLimits)})
	m.store = c.Store
	return servercheck.NewService(ctx, c, u.(usage).ServerCheckState), nil
}

// Cleanup runs when the config ends or was refused. The last config that gives
// the used limits back ends them.
func (m *ServerCheckModule) Cleanup() error {
	if m.store == nil {
		return nil
	}
	_, err := usages.Delete(m.store)
	return err
}

var (
	_ modules.SchildServiceFactory = (*ServerCheckModule)(nil)
	_ caddy.CleanerUpper           = (*ServerCheckModule)(nil)
)
