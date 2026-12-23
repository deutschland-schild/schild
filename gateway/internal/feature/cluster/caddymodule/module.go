// Package caddymodule registers the group of gateways with Caddy, as schild.cluster.
package caddymodule

import (
	"context"
	"log/slog"

	"github.com/caddyserver/caddy/v2"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
)

func init() {
	caddy.RegisterModule(new(ClusterServiceFactory))
	command_line.Register(impl.ClusterCommand)
}

var clusterStates = state_pool.New[*impl.ClusterState]()

// ClusterServiceFactory is the Caddy module schild.cluster. Caddy makes an empty one for
// every config, and Build makes the ClusterService that runs.
type ClusterServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.cluster.
func (*ClusterServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.cluster", New: func() caddy.Module { return new(ClusterServiceFactory) }}
}

func (*ClusterServiceFactory) Join(cfg *config.Site, dataDir string, log *slog.Logger) (cluster.Identity, error) {
	return impl.Join(cfg, dataDir, log)
}

func (*ClusterServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state := clusterStates.Take(c, func() *impl.ClusterState { return impl.NewClusterState(c) })
	return impl.NewClusterService(c.Config().Cluster.Enabled, state), nil
}

var (
	_ modules.SchildServiceFactory = (*ClusterServiceFactory)(nil)
	_ cluster.Joiner               = (*ClusterServiceFactory)(nil)
)
