package impl

import (
	"encoding/json"
	"net/netip"

	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
)

func (m *Behaviour) ShareCounts() { m.Engine.EnableSharing() }

func (m *Behaviour) NewCounts() []byte {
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

func (m *Behaviour) TakeCounts(counts []byte) {
	var c behaviour.Counts
	if json.Unmarshal(counts, &c) == nil {
		m.Engine.ApplyCounts(&c)
	}
}

func (m *Behaviour) AllCounts(cursor int) (page []byte, next int, err error) {
	w, next := m.Engine.WarmPage(cursor)
	page, err = json.Marshal(w)
	return page, next, err
}

func (m *Behaviour) TakeAllCounts(pages [][]byte, raise bool, skip func(client netip.Prefix) bool) error {
	states := make([]*behaviour.Warm, 0, len(pages))
	for _, p := range pages {
		var w *behaviour.Warm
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
