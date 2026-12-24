package caddy_config

import (
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// ClusterModule is the module of the group.
//
// TEMPORARY: it goes when the module changes the config of Caddy for the group itself.
const ClusterModule = "schild.cluster"

// membershipOf is nil for a gateway that runs alone, also in a build without the module.
func membershipOf(loaded map[string]modules.SchildServiceFactory) *cluster.Membership {
	if joiner, ok := loaded[ClusterModule].(cluster.Joiner); ok {
		return joiner.Membership()
	}
	return nil
}
