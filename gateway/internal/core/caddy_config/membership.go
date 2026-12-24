package caddy_config

import (
	"encoding/json"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// ClusterModule is the module of the group.
//
// TEMPORARY: it goes when the module changes the config of Caddy for the group itself.
const ClusterModule = "schild.cluster"

// MembershipOf is nil for a gateway that runs alone, also in a build without the module.
func MembershipOf(loaded map[string]modules.SchildServiceFactory) *cluster.Membership {
	if joiner, ok := loaded[ClusterModule].(cluster.Joiner); ok {
		return joiner.Membership()
	}
	return nil
}

// MembershipFromSettings is what the JSON of the module schild.cluster says, for who has no
// gateway: the adapter and the commands of the host. nil: no group. Settings for a
// module that the build lacks are an error, a gateway of a group never runs alone.
func MembershipFromSettings(settings json.RawMessage) (*cluster.Membership, error) {
	if len(settings) == 0 {
		return nil, nil
	}
	m, err := caddymodule.LoadModule(ClusterModule, settings)
	if err != nil {
		return nil, err
	}
	return MembershipOf(map[string]modules.SchildServiceFactory{ClusterModule: m}), nil
}
