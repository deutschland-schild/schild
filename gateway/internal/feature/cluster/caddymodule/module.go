// Package caddymodule registers the group of gateways with Caddy, as schild.cluster.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/for_caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
)

func init() {
	caddy.RegisterModule(new(ClusterServiceFactory))
	command_line.Register(impl.ClusterCommand)
}

var clusterStates = state_pool.New[*impl.ClusterState]()

// ClusterServiceFactory is the Caddy module schild.cluster. Caddy makes one for every
// config and fills in its settings, and Build makes the ClusterService that runs.
type ClusterServiceFactory struct {
	// The settings: Caddy fills the fields from the JSON of the module, by their
	// json tags. An unknown key is refused.
	config.ClusterConfig
}

// CaddyModule gives the module its name in the config, schild.cluster.
func (*ClusterServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.cluster", New: func() caddy.Module { return new(ClusterServiceFactory) }}
}

func (m *ClusterServiceFactory) Provision(caddy.Context) error {
	m.SetDefaults()
	return nil
}

func (m *ClusterServiceFactory) Validate() error { return m.Check() }

func (m *ClusterServiceFactory) Membership() *cluster.Membership {
	if !m.Enabled {
		return nil
	}
	return &cluster.Membership{DrainGrace: m.Drain.Grace()}
}

// StartOnlyChanges are all changes: a node joins its group once.
func (m *ClusterServiceFactory) StartOnlyChanges(running modules.SchildServiceFactory) []string {
	before, ok := running.(*ClusterServiceFactory)
	if !ok {
		return []string{"cluster"} // another module in its place
	}
	return m.ChangedKeys(&before.ClusterConfig)
}

// OwnListener has no address for a gateway that runs alone: the port is free for others.
func (m *ClusterServiceFactory) OwnListener() modules.OwnListener {
	if !m.Enabled {
		return modules.OwnListener{}
	}
	return modules.OwnListener{Setting: "cluster.listen", Address: m.Listen, Opens: true}
}

// ChangeCaddyConfig lets a gateway of a group share its certificates. Behind upstream.url
// it has none: TLS ends in front of it.
func (m *ClusterServiceFactory) ChangeCaddyConfig(next map[string]any, of modules.CaddyConfigFor) error {
	membership := m.Membership()
	if membership == nil {
		return nil
	}
	for_caddy_config.SetGracePeriod(next, membership.DrainGrace)
	if !of.Site.CaddyIngress() {
		return nil
	}
	return for_caddy_config.ShareCertificates(next)
}

func (m *ClusterServiceFactory) CheckCaddyConfig(next, _ []byte, _ modules.CaddyConfigFor) ([]string, error) {
	if m.Membership() == nil {
		return nil, nil
	}
	return nil, for_caddy_config.CheckProxyProtocol(next)
}

// Build joins the group with the first config. Every other one gets the gateway as the
// node it is already.
func (m *ClusterServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state, err := clusterStates.TakeOrLoad(c, func() (*impl.ClusterState, error) { return impl.JoinGroup(c, m.ClusterConfig) })
	if err != nil {
		return nil, err
	}
	return impl.NewClusterService(m.Enabled, state), nil
}

var (
	_ modules.SchildServiceFactory = (*ClusterServiceFactory)(nil)
	_ caddy.Provisioner            = (*ClusterServiceFactory)(nil)
	_ caddy.Validator              = (*ClusterServiceFactory)(nil)
	_ cluster.Joiner               = (*ClusterServiceFactory)(nil)
	_ modules.HasOwnListener       = (*ClusterServiceFactory)(nil)
	_ modules.ChangesCaddyConfig   = (*ClusterServiceFactory)(nil)
	_ modules.ChecksCaddyConfig    = (*ClusterServiceFactory)(nil)
	_ modules.HasStartOnlySettings = (*ClusterServiceFactory)(nil)
)
