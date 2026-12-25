package impl

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
)

// Incident aggregation (v0.5, ADR-0011, contracts/storage-bounds.md section 3):
// WAF and request-limit blocks of one client key (IPv4 address, IPv6 /64),
// one rule key (storage.RuleKey) and one UTC minute share one incident. The
// first blocked request of a key draws the number and creates the row;
// every later one shows the same number on its block page, its event
// carries it, and it only adds a hit that the incident writer folds into
// the row in batches (one transaction per flush, not one write per
// request). Behaviour and rate-limit blocks do not pass through here.

// aggFlushInterval is how often the incident writer folds pending hits
// into their rows.
const aggFlushInterval = 500 * time.Millisecond

// aggMaxTries: a hit whose row is still missing after this many flushes
// is dropped (its insert was dropped by a full queue, or the row was
// deleted).
const aggMaxTries = 3

// incidentKey says which blocked requests are one incident: those of one client
// (clientip.ClientKey) with one rule key (storage.RuleKey).
type incidentKey struct{ client, rule string }

type aggHits struct {
	stored_events.IncidentHits
	tries int
}

type aggregator struct {
	mu      sync.Mutex
	max     int
	newest  int64 // newest UTC minute seen (unix ms), -1 before the first
	open    map[incidentKey]decisions.Incident
	keys    map[decisions.Incident]incidentKey // of the numbers in open
	pending map[decisions.Incident]*aggHits
	// dropped counts hits lost because pending was full or their row never
	// appeared; the block page keeps the incident number either way.
	dropped atomic.Int64
}

func newAggregator(max int) *aggregator {
	return &aggregator{max: max, newest: -1, open: map[incidentKey]decisions.Incident{}, keys: map[decisions.Incident]incidentKey{}, pending: map[decisions.Incident]*aggHits{}}
}

// assign returns the incident number of a blocked request at tMS (unix
// ms) and whether it joined an open aggregate (then its hit is pending and
// no row must be inserted). A request of a later minute than any before
// closes every open aggregate; a request of an earlier minute, or a new key
// with every slot taken, gets a single-request incident.
func (a *aggregator) assign(k incidentKey, tMS int64, draw func() decisions.Incident) (decisions.Incident, bool) {
	minute := tMS - tMS%60000
	a.mu.Lock()
	defer a.mu.Unlock()
	if minute > a.newest {
		clear(a.open)
		clear(a.keys)
		a.newest = minute
	}
	if minute == a.newest {
		if id, ok := a.open[k]; ok {
			h := a.pending[id]
			if h == nil {
				// Normally pending empties twice a second; a store that
				// stalls must not cost memory without limit.
				if len(a.pending) >= a.max {
					a.dropped.Add(1)
					return id, true
				}
				h = &aggHits{IncidentHits: stored_events.IncidentHits{Incident: id, FirstMS: tMS, LastMS: tMS}}
				a.pending[id] = h
			}
			h.Count++
			h.FirstMS = min(h.FirstMS, tMS)
			h.LastMS = max(h.LastMS, tMS)
			return id, true
		}
	}
	id := draw()
	if minute == a.newest && len(a.open) < a.max {
		a.open[k], a.keys[id] = id, k
	}
	return id, false
}

// forget closes the aggregate of incident id, if there is one: its row was not
// stored, so later requests must not point at it.
func (a *aggregator) forget(id decisions.Incident) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if k, ok := a.keys[id]; ok {
		delete(a.keys, id)
		delete(a.open, k)
	}
}

// take returns the pending hits and how often each was tried before, and
// clears them.
func (a *aggregator) take() ([]stored_events.IncidentHits, map[decisions.Incident]int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.pending) == 0 {
		return nil, nil
	}
	out := make([]stored_events.IncidentHits, 0, len(a.pending))
	tries := make(map[decisions.Incident]int, len(a.pending))
	for id, h := range a.pending {
		out = append(out, h.IncidentHits)
		tries[id] = h.tries
	}
	a.pending = make(map[decisions.Incident]*aggHits, len(out))
	return out, tries
}

// retry puts back the hits whose row did not exist at the last flush
// (usually its insert was still queued); after aggMaxTries flushes they
// are dropped.
func (a *aggregator) retry(missing []stored_events.IncidentHits, tries map[decisions.Incident]int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, m := range missing {
		n := tries[m.Incident] + 1
		if n >= aggMaxTries {
			a.dropped.Add(m.Count)
			continue
		}
		h := a.pending[m.Incident]
		if h == nil {
			if len(a.pending) >= a.max {
				a.dropped.Add(m.Count)
				continue
			}
			a.pending[m.Incident] = &aggHits{IncidentHits: m, tries: n}
			continue
		}
		h.Count += m.Count
		h.FirstMS = min(h.FirstMS, m.FirstMS)
		h.LastMS = max(h.LastMS, m.LastMS)
		h.tries = max(h.tries, n)
	}
}
