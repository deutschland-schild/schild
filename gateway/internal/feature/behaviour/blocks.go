package behaviour

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
)

// ---------------------------------------------------------------- blocks

type blockState struct {
	until     int64 // unix nanos; 0 = none
	lastUntil int64
	level     int
	// ladder: the step an agent block replaced (FEAT-13); it stays for the next
	// scenario block, which is on the ladder.
	ladder    int
	scenario  string
	incident  string
	eventID   string
	started   int64
	netClass  string
	persisted bool // handed to Sink.Persist (and kept in long)
	// taken: another node of the group decided this block and this node
	// took it from the group's record (ApplyBlock). A node writes only the
	// blocks it decided itself to its group.
	taken bool
}

// Check runs before the WAF: an active block of the client key, then the
// rate limits of the route. It never blocks allowlisted senders or trusted
// proxies.
func (e *Engine) Check(r *Request) Verdict {
	key, bits := KeyOf(r.IP)
	if !key.IsValid() || r.Allowlisted || r.TrustedProxy {
		return Verdict{WouldRateLimit: e.observeLimits(r, key, bits, false).WouldRateLimit}
	}
	now := r.Time.UnixNano()
	var v Verdict
	e.blocks.with(key, false, func(b *blockState) {
		if b == nil || b.until <= now {
			return
		}
		if r.WebsiteAllowlisted && !IsManualScenario(b.scenario) {
			return
		}
		if r.except("behaviour") || r.except(BlockSource(b.scenario)) {
			return
		}
		v = Verdict{Block: true, Scenario: b.scenario, Until: time.Unix(0, b.until), Incident: b.incident}
	})
	if !v.Block {
		// A kept block over 24 h whose table entry was evicted.
		if lb, ok := e.longCheck(key, now); ok {
			sc := strings.TrimPrefix(lb.ab.Source, "behaviour:")
			if (!r.WebsiteAllowlisted || IsManualScenario(sc)) && !r.except("behaviour") && !r.except(BlockSource(sc)) {
				v = Verdict{Block: true, Scenario: sc, Until: time.Unix(0, lb.until), Incident: lb.ab.Incident}
			}
		}
	}
	if v.Block {
		return v
	}
	if r.WebsiteAllowlisted {
		return Verdict{WouldRateLimit: e.observeLimits(r, key, bits, false).WouldRateLimit}
	}
	if dv := e.checkDistributed(e.cfg.Load(), r); dv.RateLimited {
		return dv
	}
	return e.observeLimits(r, key, bits, true)
}

// ---------------------------------------------------------------- operator

// Release ends every block of the client key of ip, resets its counters and
// rate-limit buckets, and remembers the release time (hits before it show
// as released). It returns the number of blocks that ended.
func (e *Engine) Release(ip netip.Addr) int {
	ended, _ := e.ReleaseIncidents(ip)
	return ended
}

// ReleaseIncidents is Release and names the incidents of the blocks it
// ended: on a node of a group each of them is lifted for the group.
func (e *Engine) ReleaseIncidents(ip netip.Addr) (int, []string) {
	key, _ := KeyOf(ip)
	if !key.IsValid() {
		return 0, nil
	}
	now := e.now().UnixNano()
	ended := 0
	var incidents []string
	e.blocks.with(key, false, func(b *blockState) {
		if b != nil && b.until > now {
			ended++
			b.until = now
			incidents = append(incidents, b.incident)
		}
	})
	incidents = append(incidents, e.longIncident(key, now))
	if e.dropLong(key) && ended == 0 {
		ended++
	}
	e.reportEnded(now, incidents...)
	e.clients.delete(key)
	for _, l := range e.cfg.Load().limits {
		e.buckets.delete(bucketKey{key, l.idx})
	}
	e.released.with(key, true, func(t *int64) { *t = now })
	var named []string
	for _, in := range incidents {
		if in != "" && !slices.Contains(named, in) {
			named = append(named, in)
		}
	}
	return ended, named
}

// BlockInfo describes a running block.
type BlockInfo struct {
	Scenario string
	Since    time.Time
	Until    time.Time
	Level    int
	Incident string
	EventID  string
	// NetClass whose ladder set the duration, Duration the whole block and
	// Persisted whether it is kept in schild.db (FEAT-05 amendment).
	NetClass  string
	Duration  time.Duration
	Persisted bool
	// Taken: another node of the group decided the block (blockState.taken).
	Taken bool
}

// ActiveBlock returns the running block of the client key of ip.
func (e *Engine) ActiveBlock(ip netip.Addr) (BlockInfo, bool) {
	key, _ := KeyOf(ip)
	var bi BlockInfo
	ok := false
	if !key.IsValid() {
		return bi, false
	}
	now := e.now().UnixNano()
	e.blocks.with(key, false, func(b *blockState) {
		if b != nil && b.until > now {
			st := time.Unix(0, b.started).UTC()
			bi, ok = BlockInfo{Scenario: b.scenario, Since: st, Until: time.Unix(0, b.until).UTC(), Level: b.level, Incident: b.incident, EventID: b.eventID,
				NetClass: b.netClass, Duration: time.Unix(0, b.until).Sub(st.Truncate(time.Second)), Persisted: b.persisted, Taken: b.taken}, true
		}
	})
	if !ok {
		if lb, found := e.longCheck(key, now); found {
			st, _ := time.Parse(time.RFC3339, lb.ab.Since)
			bi, ok = BlockInfo{Scenario: strings.TrimPrefix(lb.ab.Source, "behaviour:"), Since: st, Until: time.Unix(0, lb.until).UTC(), Level: lb.ab.Level,
				Incident: lb.ab.Incident, EventID: lb.eventID, NetClass: lb.ab.NetClass, Duration: time.Duration(lb.ab.DurationS) * time.Second, Persisted: true,
				Taken: lb.taken}, true
		}
	}
	return bi, ok
}

// ReleasedSince reports whether the client key of ip was released after t.
func (e *Engine) ReleasedSince(ip netip.Addr, t time.Time) bool {
	key, _ := KeyOf(ip)
	if !key.IsValid() {
		return false
	}
	var at int64
	e.released.with(key, false, func(v *int64) {
		if v != nil {
			at = *v
		}
	})
	return at != 0 && at >= t.UnixNano()
}

// ActiveBlocks counts running blocks per scenario.
func (e *Engine) ActiveBlocks() map[string]int {
	now := e.now().UnixNano()
	out := map[string]int{}
	e.blocks.sweep(func(_ Key, b *blockState) bool {
		if b.until > now {
			out[b.scenario]++
		}
		return false
	})
	return out
}

// Counts24h returns hits and would-block hits of a scenario in the last 24 h.
func (e *Engine) Counts24h(scenario string) (hits, would int) {
	now := e.now()
	return int(e.stats.sum("hit:"+scenario, now)), int(e.stats.sum("would:"+scenario, now))
}

// LimitMatched24h returns the requests that fell under a limit in the last
// 24 h, over it or not (FEAT-05). A limit that is off counts nothing.
func (e *Engine) LimitMatched24h(id string) int { return int(e.stats.sum("rlm:"+id, e.now())) }

// LimitCounts24h returns requests over a limit and distinct client keys in
// the last 24 h.
func (e *Engine) LimitCounts24h(id string) (exceeded, clients int) {
	now := e.now()
	return int(e.stats.sum("rl:"+id, now)), int(e.stats.distinct("rlc:"+id, now) + 0.5)
}

// Sweep drops idle entries: clients idle longer than an hour (or the slow
// login window), buckets that refilled, blocks a day after they ended.
func (e *Engine) Sweep() {
	now := e.now().UnixNano()
	c := e.cfg.Load()
	idle := int64(time.Hour)
	if s := int64(c.thr[config.ScenarioLoginBruteforce].SlowWindowS) * int64(time.Second); s > idle {
		idle = s
	}
	e.clients.sweep(func(_ Key, s *clientState) bool { return now-s.seen > idle })
	e.buckets.sweep(func(_ bucketKey, b *bucket) bool { return now-b.last > int64(24*time.Hour) })
	// A block that runs is never dropped: one set by hand or by an agent has
	// no ladder memory (lastUntil 0) and went with the first sweep.
	e.blocks.sweep(func(_ Key, b *blockState) bool { return b.until <= now && now-b.lastUntil > int64(repeatMemory) })
	e.sweepLong(now)
	e.released.sweep(func(_ Key, t *int64) bool { return now-*t > int64(30*24*time.Hour) })
	e.sweepDistributed(time.Unix(0, now))
}

// Sizes reports the number of entries per table (tests, metrics).
func (e *Engine) Sizes() (clients, buckets, blocks int) {
	return e.clients.len(), e.buckets.len(), e.blocks.len()
}
