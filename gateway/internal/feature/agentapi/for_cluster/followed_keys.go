package for_cluster

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// SwitchOfGroup is the switch of the agent API, which each gateway has in memory.
type SwitchOfGroup interface {
	// FollowSwitch brings the switch into force that another gateway stored. The fields of
	// it can arrive one by one, and an empty value says that the settings decide again.
	FollowSwitch(ctx context.Context, value []byte)
}

// FollowedKeys is the switch: it holds for all gateways of the group. key is where it lies
// in schild.db.
func FollowedKeys(key string, agentSwitch SwitchOfGroup) []cluster.FollowedKey {
	return []cluster.FollowedKey{{Key: key, Follow: agentSwitch.FollowSwitch}}
}
