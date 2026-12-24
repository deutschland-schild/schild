package impl

import (
	"encoding/json"
	"net/netip"

	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
)

func (m *BehaviourService) ShareCounts() bool {
	m.Engine.EnableSharing()
	return true
}

func (m *BehaviourService) NewCounts() []byte {
	c := m.Engine.TakeCounts()
	if c == nil {
		return nil
	}
	body, err := json.Marshal(c)
	if err != nil {
		return nil
	}
	return body
}

func (m *BehaviourService) TakeCounts(counts []byte) {
	var c behaviour_engine.Counts
	if json.Unmarshal(counts, &c) == nil {
		m.Engine.ApplyCounts(&c)
	}
}

func (m *BehaviourService) AllCounts(cursor int) (page []byte, next int, err error) {
	w, next := m.Engine.WarmPage(cursor)
	page, err = json.Marshal(w)
	return page, next, err
}

func (m *BehaviourService) TakeAllCounts(pages [][]byte, raise bool, skip func(client netip.Prefix) bool) error {
	states := make([]*behaviour_engine.Warm, 0, len(pages))
	for _, p := range pages {
		var w *behaviour_engine.Warm
		if err := json.Unmarshal(p, &w); err != nil {
			return err
		}
		if w != nil {
			states = append(states, w)
		}
	}
	for _, w := range states {
		m.Engine.ApplyWarm(w, raise, skip)
	}
	return nil
}
