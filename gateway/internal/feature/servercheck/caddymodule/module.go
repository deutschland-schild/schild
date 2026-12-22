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

type usage struct{ *servercheck.Usage }

// Destruct implements caddy.Destructor.
func (usage) Destruct() error { return nil }

// ServerCheckModule is the Caddy module schild.servercheck.
type ServerCheckModule struct {
	store *store.Store // the key in usages, nil before New
}

// CaddyModule implements caddy.Module.
func (*ServerCheckModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.servercheck", New: func() caddy.Module { return new(ServerCheckModule) }}
}

// New implements modules.Module.
func (m *ServerCheckModule) New(ctx context.Context, c modules.Core) (modules.Running, error) {
	u, _ := usages.LoadOrStore(c.Store, usage{servercheck.NewUsage(servercheck.DefaultLimits)})
	m.store = c.Store
	return servercheck.NewService(ctx, c, u.(usage).Usage), nil
}

// Cleanup implements caddy.CleanerUpper.
func (m *ServerCheckModule) Cleanup() error {
	if m.store == nil {
		return nil
	}
	_, err := usages.Delete(m.store)
	return err
}

var (
	_ modules.Module     = (*ServerCheckModule)(nil)
	_ caddy.CleanerUpper = (*ServerCheckModule)(nil)
)
