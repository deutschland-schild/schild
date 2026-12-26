package internal

import (
	"container/list"
	"sync"
	"time"
)

// byteBudget is a byte semaphore for in-flight request bodies.
type byteBudget struct {
	mu        sync.Mutex
	used, max int64
}

// requestCounter counts requests, or failures, per key in a 15 minute window. It holds at
// most maxKeys keys; when full, the least recently used key is evicted. Eviction
// never resets other keys (a flood of new addresses cannot wipe the
// counters of the addresses that matter), and every key keeps at most
// limit+1 timestamps.
type requestCounter struct {
	mu      sync.Mutex
	maxKeys int
	ll      *list.List
	m       map[string]*list.Element
}

type requestsOfKey struct {
	key    string
	events []time.Time
}

const (
	maxFailures    = 10
	maxCountedKeys = 50000
	countingWindow = 15 * time.Minute
)

func newRequestCounter() *requestCounter { return newRequestCounterOf(maxCountedKeys) }

func newRequestCounterOf(n int) *requestCounter {
	return &requestCounter{maxKeys: n, ll: list.New(), m: map[string]*list.Element{}}
}

func (b *byteBudget) take(n int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > b.max-b.used {
		return false
	}
	b.used += n
	return true
}

func (b *byteBudget) give(n int64) {
	b.mu.Lock()
	b.used -= n
	b.mu.Unlock()
}

// allow reports whether key may go on. perWindow > 0 counts this call as an
// event (requests); perWindow 0 only checks recorded failures.
func (l *requestCounter) allow(key string, now time.Time, perWindow int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	en := l.entry(key)
	limit := maxFailures
	if perWindow > 0 {
		limit = perWindow
	}
	if perWindow > 0 {
		en.prune(now, limit)
		en.events = append(en.events, now)
	} else {
		en.prune(now, limit+1)
	}
	return len(en.events) <= limit
}

// refund takes back the newest event of key (a request that was answered
// with 503 busy, or one that turned out to be an enrolled agent's).
func (l *requestCounter) refund(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, ok := l.m[key]; ok {
		en := e.Value.(*requestsOfKey)
		if n := len(en.events); n > 0 {
			en.events = en.events[:n-1]
		}
	}
}

func (l *requestCounter) fail(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	en := l.entry(key)
	en.prune(now, maxFailures)
	en.events = append(en.events, now)
}

func (l *requestCounter) entry(key string) *requestsOfKey {
	if e, ok := l.m[key]; ok {
		l.ll.MoveToFront(e)
		return e.Value.(*requestsOfKey)
	}
	for l.ll.Len() >= l.maxKeys {
		old := l.ll.Back()
		l.ll.Remove(old)
		delete(l.m, old.Value.(*requestsOfKey).key)
	}
	en := &requestsOfKey{key: key}
	l.m[key] = l.ll.PushFront(en)
	return en
}

func (en *requestsOfKey) prune(now time.Time, keep int) {
	i := 0
	for i < len(en.events) && now.Sub(en.events[i]) >= countingWindow {
		i++
	}
	en.events = en.events[i:]
	if len(en.events) > keep {
		en.events = en.events[len(en.events)-keep:]
	}
}
