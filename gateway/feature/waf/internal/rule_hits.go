package internal

import (
	"sync"
	"time"
)

// ruleHits counts matches per rule id per hour over 24 hours.
type ruleHits struct {
	mu    sync.Mutex
	rules map[string]*[24]hourSlot
}

type hourSlot struct {
	hour int64
	n    int64
}

func newRuleHits() *ruleHits { return &ruleHits{rules: map[string]*[24]hourSlot{}} }

// ofLastDay lists every rule with hits in the last 24 hours.
func (h *ruleHits) ofLastDay(now time.Time) map[string]int64 {
	hr := now.Unix() / 3600
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[string]int64{}
	for r, s := range h.rules {
		var n int64
		for _, c := range s {
			if c.hour > hr-24 && c.hour <= hr {
				n += c.n
			}
		}
		if n > 0 {
			out[r] = n
		}
	}
	return out
}

// add counts one hit of rule at now.
func (h *ruleHits) add(rule string, now time.Time) {
	hr := now.Unix() / 3600
	h.mu.Lock()
	s, ok := h.rules[rule]
	if !ok {
		s = &[24]hourSlot{}
		h.rules[rule] = s
	}
	c := &s[hr%24]
	if c.hour != hr {
		*c = hourSlot{hour: hr}
	}
	c.n++
	h.mu.Unlock()
}
