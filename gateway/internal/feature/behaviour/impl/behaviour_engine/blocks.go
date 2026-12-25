package behaviour_engine

import (
	"net/netip"
	"slices"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
)

// ---------------------------------------------------------------- blocks

type blockState struct {
	until     int64 // unix nanos; 0 = none
	lastUntil int64
	level     int
	// ladder: the step an agent block replaced (FEAT-13); it stays for the next
	// scenario block, which is on the ladder.
	ladder    int
	source    decisions.Source
	incident  decisions.Incident
	eventID   string
	started   int64
	netClass  netclass.Class
	persisted bool // handed to Sink.Persist (and kept in long)
	// taken: another node of the group decided this block and this node
	// took it from the group's record (ApplyBlock). A node writes only the
	// blocks it decided itself to its group.
	taken bool
}

// Check runs before the WAF: an active block of the client key, then the
// rate limits of the route. It never blocks allowlisted senders or trusted
// proxies. Of the block it returns what the answer needs.
func (e *Engine) Check(r *Request) (b behaviour.Block, blocked bool, hit RateLimitHit) {
	key, bits := KeyOf(r.IP)
	if !key.IsValid() || r.Allowlisted || r.TrustedProxy {
		return b, false, e.observeLimits(r, key, bits, false)
	}
	now := r.Time.UnixNano()
	stops := func(source decisions.Source) bool {
		if r.WebsiteAllowlisted && !source.IsManual() {
			return false
		}
		return !excepted(r, decisions.AnyBehaviour) && !excepted(r, source)
	}
	e.blocks.with(key, false, func(s *blockState) {
		if s != nil && s.until > now && stops(s.source) {
			b, blocked = behaviour.Block{Key: key, Source: s.source, Until: time.Unix(0, s.until), Incident: s.incident}, true
		}
	})
	if blocked {
		return b, true, hit
	}
	// A kept block over 24 h whose table entry was evicted.
	if lb, ok := e.longCheck(key, now); ok {
		if stops(lb.ab.Source) {
			return behaviour.Block{Key: key, Source: lb.ab.Source, Until: time.Unix(0, lb.until), Incident: lb.ab.Incident}, true, hit
		}
	}
	if r.WebsiteAllowlisted {
		return b, false, e.observeLimits(r, key, bits, false)
	}
	if hit = e.checkDistributed(e.cfg.Load(), r); hit.Stops() {
		return b, false, hit
	}
	return b, false, e.observeLimits(r, key, bits, true)
}

// ---------------------------------------------------------------- operator

// release ends every block of the client key of ip, resets its counters and
// rate-limit buckets, and remembers the release time (hits before it show
// as released). It returns the number of blocks that ended.
func (e *Engine) release(ip netip.Addr) int {
	ended, _ := e.ReleaseIncidents(ip)
	return ended
}

// ReleaseIncidents is release and names the incidents of the blocks it
// ended: on a node of a group each of them is lifted for the group.
func (e *Engine) ReleaseIncidents(ip netip.Addr) (int, []decisions.Incident) {
	key, _ := KeyOf(ip)
	if !key.IsValid() {
		return 0, nil
	}
	now := e.now().UnixNano()
	ended := 0
	var incidents []decisions.Incident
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
		e.buckets.delete(bucketKey{key, l.count})
	}
	e.released.with(key, true, func(t *int64) { *t = now })
	var named []decisions.Incident
	for _, in := range incidents {
		if !in.IsZero() && !slices.Contains(named, in) {
			named = append(named, in)
		}
	}
	return ended, named
}

// block is the running block of key that s holds.
func (s *blockState) block(key Key) behaviour.Block {
	since, until := time.Unix(0, s.started).UTC(), time.Unix(0, s.until).UTC()
	return behaviour.Block{Key: key, Source: s.source, Since: since, Until: until, Level: s.level, Incident: s.incident, EventID: s.eventID,
		NetClass: s.netClass, Duration: until.Sub(since.Truncate(time.Second)), Persisted: s.persisted, Taken: s.taken}
}

// block is the running block of key that is kept.
func (lb longBlock) block(key Key) behaviour.Block {
	since, _ := time.Parse(time.RFC3339, lb.ab.Since)
	return behaviour.Block{Key: key, Source: lb.ab.Source, Since: since, Until: time.Unix(0, lb.until).UTC(), Level: lb.ab.Level,
		Incident: lb.ab.Incident, EventID: lb.eventID, NetClass: lb.ab.NetClass, Duration: time.Duration(lb.ab.DurationS) * time.Second, Persisted: true, Taken: lb.taken}
}

// ActiveBlock returns the running block of the client key of ip.
func (e *EngineState) ActiveBlock(ip netip.Addr) (b behaviour.Block, ok bool) {
	key, _ := KeyOf(ip)
	if !key.IsValid() {
		return b, false
	}
	now := e.now().UnixNano()
	e.blocks.with(key, false, func(s *blockState) {
		if s != nil && s.until > now {
			b, ok = s.block(key), true
		}
	})
	if !ok {
		if lb, found := e.longCheck(key, now); found {
			b, ok = lb.block(key), true
		}
	}
	return b, ok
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

// ActiveBlocks counts running blocks per source.
func (e *Engine) ActiveBlocks() map[decisions.Source]int {
	now := e.now().UnixNano()
	out := map[decisions.Source]int{}
	e.blocks.sweep(func(_ Key, b *blockState) bool {
		if b.until > now {
			out[b.source]++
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

// sizes reports the number of entries per table.
func (e *Engine) sizes() (clients, buckets, blocks int) {
	return e.clients.len(), e.buckets.len(), e.blocks.len()
}
