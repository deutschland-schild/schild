package internal

import (
	"sync"
	"time"
)

// IntegrationAPIState counts the calls and the changes. It outlives a reload of the config,
// so that a reload gives nobody a new budget.
type IntegrationAPIState struct {
	callLimits   callLimits
	changeBudget changeBudget
}

func NewIntegrationAPIState() *IntegrationAPIState { return new(IntegrationAPIState) }

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*IntegrationAPIState) Destruct() error { return nil }

// callLimits bounds the calls per portal key and per session. Entries without
// a call in the last minute are dropped, so a portal that opens a session
// per visit leaves nothing behind.
type callLimits struct {
	mu        sync.Mutex
	callers   map[string]*callerLimit
	lastSweep time.Time
}

// callerLimit is what a key or a session used in the last minute, and its calls that run.
type callerLimit struct {
	window   []time.Time
	inFlight int
}

func (l *callLimits) admit(key string, perMinute, concurrent int, now time.Time) (release func(), retry int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.callers == nil {
		l.callers = map[string]*callerLimit{}
	}
	if now.Sub(l.lastSweep) >= time.Minute {
		l.lastSweep = now
		for k, c := range l.callers {
			if c.inFlight == 0 && (len(c.window) == 0 || now.Sub(c.window[len(c.window)-1]) >= time.Minute) {
				delete(l.callers, k)
			}
		}
	}
	c := l.callers[key]
	if c == nil {
		c = &callerLimit{}
		l.callers[key] = c
	}
	cut := 0
	for cut < len(c.window) && now.Sub(c.window[cut]) >= time.Minute {
		cut++
	}
	c.window = c.window[cut:]
	if len(c.window) >= perMinute {
		return nil, max(1, int((time.Minute-now.Sub(c.window[0])).Seconds()+0.999))
	}
	if c.inFlight >= concurrent {
		return nil, 1
	}
	c.window = append(c.window, now)
	c.inFlight++
	return func() {
		l.mu.Lock()
		c.inFlight--
		l.mu.Unlock()
	}, 0
}

// changeBudget bounds the changes of one website and of all portals together
// in a rolling hour: every rule exception builds the rules again.
type changeBudget struct {
	mu         sync.Mutex
	perWebsite map[string][]time.Time
	all        []time.Time
}

// take notes a change; ok false: the budget is used up, retry after seconds.
func (b *changeBudget) take(website string, perWebsite, total int, now time.Time) (ok bool, retry int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.perWebsite == nil {
		b.perWebsite = map[string][]time.Time{}
	}
	b.all = withinAnHour(b.all, now)
	ws := withinAnHour(b.perWebsite[website], now)
	wait := func(ts []time.Time) int { return max(1, int((time.Hour-now.Sub(ts[0])).Seconds()+0.999)) }
	switch {
	case len(ws) >= perWebsite:
		b.perWebsite[website] = ws
		return false, wait(ws)
	case len(b.all) >= total:
		return false, wait(b.all)
	}
	if len(ws) == 0 {
		// Websites without a change in the last hour leave the map.
		for k, v := range b.perWebsite {
			if v = withinAnHour(v, now); len(v) == 0 {
				delete(b.perWebsite, k)
			}
		}
	}
	b.perWebsite[website] = append(ws, now)
	b.all = append(b.all, now)
	return true, 0
}

func withinAnHour(ts []time.Time, now time.Time) []time.Time {
	cut := 0
	for cut < len(ts) && now.Sub(ts[cut]) >= time.Hour {
		cut++
	}
	return ts[cut:]
}
