package behaviour_engine

import (
	"fmt"
	"regexp"
	"slices"
	"sync"
)

// countNumbers gives every limit the number its counts lie under. A limit keeps its number as
// long as each config has it, wherever it stands in the list.
type countNumbers struct {
	mu   sync.Mutex
	of   map[string]uint32 // by countName, those of the config set last
	last uint32
}

// number sets Limit.count of the limits of a config.
func (n *countNumbers) number(limits []*Limit) {
	n.mu.Lock()
	defer n.mu.Unlock()
	next := make(map[string]uint32, len(limits))
	for _, l := range limits {
		name := l.countName()
		for { // two limits that say the same count for themselves
			if _, taken := next[name]; !taken {
				break
			}
			name += "+"
		}
		number, known := n.of[name]
		if !known {
			// Never one that was used: its counts may still lie in the table.
			n.last++
			number = n.last
		}
		next[name], l.count = number, number
	}
	n.of = next
}

// countName is what makes l the same limit in the next config: its id, or what it says when
// the id is only its position in the list.
func (l *Limit) countName() string {
	if !idOfPosition.MatchString(l.ID) {
		return l.ID
	}
	methods := slices.Sorted(slices.Values(l.Methods))
	return fmt.Sprintf("%q %q %q %d %s %d", l.site, l.Route, methods, l.Limit, l.Window, l.Burst)
}

// idOfPosition is the id a limit without one gets from BehaviourConfig.
var idOfPosition = regexp.MustCompile(`^config-[0-9]+$`)
