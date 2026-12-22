package impl

import (
	"bytes"
	"errors"
	"net/http"
	"sync"
	"time"

	contract "github.com/deutschland-schild/schild/contract/integration"
)

// ---------------------------------------------------------------- writers

type bufWriter struct {
	h      http.Header
	status int
	wrote  bool
	buf    bytes.Buffer
}

func (b *bufWriter) Header() http.Header { return b.h }
func (b *bufWriter) WriteHeader(code int) {
	if !b.wrote {
		b.status, b.wrote = code, true
	}
}
func (b *bufWriter) Write(p []byte) (int, error) {
	if !b.wrote {
		b.WriteHeader(200)
	}
	if b.buf.Len() > contract.MaxBytes+1 {
		return 0, errors.New("response too large")
	}
	return b.buf.Write(p)
}

// ---------------------------------------------------------------- limits

type credLimit struct {
	window   []time.Time
	inFlight int
}

// IntegrationAPIState counts the calls and the changes. It outlives a reload of the config,
// so that a reload gives nobody a new budget.
type IntegrationAPIState struct {
	limits limiter
	writes writeBudget
}

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*IntegrationAPIState) Destruct() error { return nil }

// limiter bounds the calls per portal key and per session. Entries without
// a call in the last minute are dropped, so a portal that opens a session
// per visit leaves nothing behind.
type limiter struct {
	mu    sync.Mutex
	m     map[string]*credLimit
	swept time.Time
}

func (l *limiter) admit(key string, perMinute, concurrent int, now time.Time) (release func(), retry int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string]*credLimit{}
	}
	if now.Sub(l.swept) >= time.Minute {
		l.swept = now
		for k, c := range l.m {
			if c.inFlight == 0 && (len(c.window) == 0 || now.Sub(c.window[len(c.window)-1]) >= time.Minute) {
				delete(l.m, k)
			}
		}
	}
	c := l.m[key]
	if c == nil {
		c = &credLimit{}
		l.m[key] = c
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

// writeBudget bounds the changes of one website and of all portals together
// in a rolling hour: every rule exception builds the rules again.
type writeBudget struct {
	mu      sync.Mutex
	website map[string][]time.Time
	all     []time.Time
}

func trim(ts []time.Time, now time.Time) []time.Time {
	cut := 0
	for cut < len(ts) && now.Sub(ts[cut]) >= time.Hour {
		cut++
	}
	return ts[cut:]
}

// take notes a change; ok false: the budget is used up, retry after seconds.
func (b *writeBudget) take(website string, perWebsite, total int, now time.Time) (ok bool, retry int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.website == nil {
		b.website = map[string][]time.Time{}
	}
	b.all = trim(b.all, now)
	ws := trim(b.website[website], now)
	wait := func(ts []time.Time) int { return max(1, int((time.Hour-now.Sub(ts[0])).Seconds()+0.999)) }
	switch {
	case len(ws) >= perWebsite:
		b.website[website] = ws
		return false, wait(ws)
	case len(b.all) >= total:
		return false, wait(b.all)
	}
	if len(ws) == 0 {
		// Websites without a change in the last hour leave the map.
		for k, v := range b.website {
			if v = trim(v, now); len(v) == 0 {
				delete(b.website, k)
			}
		}
	}
	b.website[website] = append(ws, now)
	b.all = append(b.all, now)
	return true, 0
}
