package impl

import (
	"sync"
	"sync/atomic"

	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/config"
)

const (
	// noSlot is a request of no website, or of one that schild sees no request of.
	noSlot = -1
	// defaultSlots are the slots without a setting: the tracked websites and _other.
	defaultSlots = websites.MaxTracked + 1
)

// websiteSlots say which counters a website has. The first websites of a gateway have a slot
// each (monitoring.websites.max_tracked), and the last slot sums up the others as _other.
//
// A website keeps its slot through every reload, so a counter never moves from one website
// to another. One that is gone keeps its slot and its name, because buckets that are still
// open hold its counts. A new website takes a slot nobody had since the start; when none is
// left it counts in _other until the next start.
//
// They never change: another config brings others (slotsOfRunningWebsites).
type websiteSlots struct {
	websites  *modules.WebsitesOfConfig
	seen      int            // websites whose requests schild sees
	names     []string       // by slot, "" for one nobody had yet
	slots     map[string]int // of the websites that schild sees requests of
	kept      map[string]int // of every website in names, also of those that are gone
	otherSlot int
	own       boundedCache[string] // the answers of ownHost, "" for no
}

// newWebsiteSlots gives the websites their slots. before are those of the config before, nil
// for the first.
func newWebsiteSlots(before *websiteSlots, now *modules.WebsitesOfConfig, maxTracked int) *websiteSlots {
	s := &websiteSlots{websites: now, seen: now.SeenBySchild(), names: make([]string, maxTracked+1), slots: map[string]int{}, kept: map[string]int{}, otherSlot: maxTracked}
	s.own.init()
	s.names[s.otherSlot] = websites.OtherSite
	next := 0
	if before != nil {
		copy(s.names, before.names)
	}
	for ; next < s.otherSlot && s.names[next] != ""; next++ {
		s.kept[s.names[next]] = next
	}
	for _, w := range now.Websites {
		if w.Protection == websites.Unprotected {
			continue
		}
		slot, ok := s.kept[w.ID]
		switch {
		case ok:
		case next < s.otherSlot:
			slot = next
			s.names[slot], s.kept[w.ID] = w.ID, slot
			next++
		default:
			slot = s.otherSlot
		}
		s.slots[w.ID] = slot
	}
	return s
}

// slotOf is the slot of a website of the config, or of websites.OtherSite; noSlot for any
// other id and for a website that schild sees no request of.
func (s *websiteSlots) slotOf(id string) int {
	if id == websites.OtherSite {
		return s.otherSlot
	}
	if slot, ok := s.slots[id]; ok {
		return slot
	}
	return noSlot
}

// slotToCount is the slot a request of the website id counts in. A request that began before
// a reload can end after it, and its website may be gone by then.
func (s *websiteSlots) slotToCount(id string) int {
	if slot, ok := s.slots[id]; ok {
		return slot
	}
	if slot, ok := s.kept[id]; ok {
		return slot
	}
	return noSlot
}

// tracked reports whether a website of the config has a slot of its own.
func (s *websiteSlots) tracked(id string) bool {
	slot, ok := s.slots[id]
	return ok && slot != s.otherSlot
}

// name is the website of a slot, or websites.OtherSite; "" for a slot nobody had yet.
func (s *websiteSlots) name(slot int) string {
	if slot < 0 || slot >= len(s.names) {
		return ""
	}
	return s.names[slot]
}

// ownHost reports whether host (a Referer host, optional port) is a host of any website of
// this gateway (websites.Set.OwnHost). A host seen before is answered without an allocation.
func (s *websiteSlots) ownHost(host string) bool {
	if s == nil || host == "" {
		return false
	}
	return s.own.get(host, func(h string) string {
		if s.websites.OwnHost(h) {
			return "own"
		}
		return ""
	}) != ""
}

// slotsOfRunningWebsites are the slots for the config that runs. A monitor has one from its
// start to its end.
type slotsOfRunningWebsites struct {
	running    func() *modules.WebsitesOfConfig
	maxTracked int

	lock    sync.Mutex // held while the slots move on to another config
	current atomic.Pointer[websiteSlots]
}

// newSlotsOfRunningWebsites: running is nil for a monitor without numbers of each website.
func newSlotsOfRunningWebsites(running func() *modules.WebsitesOfConfig, maxTracked int) *slotsOfRunningWebsites {
	return &slotsOfRunningWebsites{running: running, maxTracked: maxTracked}
}

// now are the slots of the websites that run, nil without numbers of each website.
func (s *slotsOfRunningWebsites) now() *websiteSlots {
	if s == nil || s.running == nil {
		return nil
	}
	if slots := s.current.Load(); slots != nil && slots.websites == s.running() {
		return slots
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	// Asked again under the lock: who comes late must not go back to the config before.
	running, slots := s.running(), s.current.Load()
	if slots == nil || slots.websites != running {
		slots = newWebsiteSlots(slots, running, s.maxTracked)
		s.current.Store(slots)
	}
	return slots
}

// maxTrackedOf is how many websites have numbers of their own.
func maxTrackedOf(cfg config.WebsitesConfig) int {
	if cfg.MaxTracked <= 0 {
		return config.DefaultMaxTracked
	}
	return min(cfg.MaxTracked, config.MaxMaxTracked)
}
