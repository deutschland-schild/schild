package impl

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// FollowedKeys is the switch: it holds for all gateways of the group.
func (s *AgentAPIService) FollowedKeys() []cluster.FollowedKey {
	return []cluster.FollowedKey{{Key: switchKey, Follow: s.FollowSwitch}}
}

// FollowSwitch brings the switch into force after another gateway of a group
// changed it (ADR-0010). enabled false in the settings of this gateway stays final,
// as for its own dashboard. The fields can arrive one by one, and an empty value says that
// the settings decide again.
func (s *AgentAPIService) FollowSwitch(_ context.Context, v []byte) {
	s.agentSwitch.mu.Lock()
	defer s.agentSwitch.mu.Unlock()
	var overlay *switchOverlay
	if len(v) > 0 {
		o, whole, err := decodeOverlay(v)
		if err != nil {
			s.log.Warn("agent API: the switch another node set is not readable; this node keeps its own")
			return
		}
		if !whole {
			return // what holds stays until the rest arrives
		}
		overlay = o
	}
	follower := s.follower()
	before := s.agentSwitch.on(follower)
	s.agentSwitch.overlay = overlay
	next := s.agentSwitch.on(follower)
	if next == before {
		return
	}
	if !next {
		follower.listener.close(s.log)
	} else if s.agentSwitch.serving != nil {
		if err := follower.listener.open(follower); err != nil {
			s.log.Error("agent API listener not started after another node switched it on (request handling is not affected)", "addr", follower.apiConfig.Listen, "err", err)
		}
	}
	s.log.Info("agent API switched by another node of the group", "enabled", next)
}
