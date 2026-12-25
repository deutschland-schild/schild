package behaviour_engine

import (
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
)

// Blocks set through the agent API (FEAT-13). They live in the same table as the
// blocks of the scenarios, so every request meets them in Check, but they stand
// outside the ladder: an agent chooses the duration, and neither setting nor
// lifting one moves the counters or the ladder of a client.

// SetAgentBlock starts the block before it returns. created is false when a
// block of this client key runs already: that one stands, its end does not
// move.
func (e *EngineState) SetAgentBlock(a behaviour.NewBlock, incident decisions.Incident) (info behaviour.Block, created bool) {
	key, bits := KeyOf(a.Client)
	if !key.IsValid() {
		return behaviour.Block{}, false
	}
	now := a.Time.UnixNano()
	until := a.Time.Truncate(time.Second).Add(a.Duration)
	persist := a.Duration > persistOver
	e.blocks.with(key, true, func(b *blockState) {
		if b.until > now {
			return
		}
		*b = blockState{until: until.UnixNano(), lastUntil: b.lastUntil, level: 1, ladder: b.ladderLevel(), source: a.By, incident: incident,
			eventID: a.EventID, started: now, netClass: a.NetClass, persisted: persist}
		created = true
	})
	if !created {
		info, _ = e.ActiveBlock(a.Client)
		return info, false
	}
	if persist {
		e.keepLong(key, events.ActiveBlock{ClientKey: key.Addr().String(), KeyBits: bits, NetClass: a.NetClass, Source: a.By, Level: 1,
			DurationS: int(a.Duration / time.Second), Since: a.Time.UTC().Truncate(time.Second).Format(time.RFC3339), Until: until.UTC().Format("2006-01-02T15:04:05Z"),
			Incident: incident}, a.EventID, false)
	}
	return behaviour.Block{Key: key, Source: a.By, Since: a.Time.UTC(), Until: until.UTC(), Level: 1, Incident: incident, EventID: a.EventID, NetClass: a.NetClass,
		Duration: a.Duration, Persisted: persist}, true
}

// ladderLevel is the step of the ladder this client stands on: an agent block
// and a block by hand (FEAT-10) show level 1 and keep the step they replaced.
func (b *blockState) ladderLevel() int {
	if b.source.IsManual() {
		return b.ladder
	}
	return b.level
}

// IncidentRunning reports whether the block of an incident runs. The stored
// address is not needed: retention may have shortened it, the block still runs.
func (e *EngineState) IncidentRunning(incident decisions.Incident) bool {
	if incident.IsZero() {
		return false
	}
	now := e.now().UnixNano()
	running := false
	e.blocks.sweep(func(_ Key, b *blockState) bool {
		running = running || (b.incident == incident && b.until > now)
		return false
	})
	return running || e.longKey(incident, now).IsValid()
}

// longKey is the client key of the kept block of an incident that runs.
func (e *EngineState) longKey(incident decisions.Incident, now int64) Key {
	if e.long.n.Load() == 0 {
		return Key{}
	}
	e.long.mu.Lock()
	defer e.long.mu.Unlock()
	for k, v := range e.long.m {
		if v.ab.Incident == incident && v.until > now {
			return k
		}
	}
	return Key{}
}

// LiftIncident ends the running block of an incident and nothing else: no
// exception, and counters, buckets, ladder and release time stay, unlike
// ReleaseIncidents. It reports whether a block ended.
func (e *EngineState) LiftIncident(incident decisions.Incident) bool {
	if incident.IsZero() {
		return false
	}
	now := e.now().UnixNano()
	ended := false
	e.blocks.sweep(func(_ Key, b *blockState) bool {
		if b.incident == incident && b.until > now {
			b.until = now
			ended = true
		}
		return false
	})
	if k := e.longKey(incident, now); k.IsValid() {
		e.dropLong(k)
		ended = true
	}
	if ended {
		e.reportEnded(now, incident)
	}
	return ended
}

// IncidentKey is the client key of the running block of an incident.
func (e *EngineState) IncidentKey(incident decisions.Incident) (Key, bool) {
	if incident.IsZero() {
		return Key{}, false
	}
	now := e.now().UnixNano()
	var key Key
	e.blocks.sweep(func(k Key, b *blockState) bool {
		if b.incident == incident && b.until > now {
			key = k
		}
		return false
	})
	if !key.IsValid() {
		key = e.longKey(incident, now)
	}
	return key, key.IsValid()
}

// validKept reports whether the duration of a kept row fits its source: the
// step of the ladder, for an agent block anything up to the cap of the net
// class, for a block by hand (FEAT-10) up to 7 days, at level 1.
func validKept(ab events.ActiveBlock) bool {
	if ab.Source == decisions.Dashboard {
		return ab.Level == 1 && ab.DurationS <= events.MaxBlockHostingS
	}
	if ab.Source.IsAgent() {
		limit := events.MaxBlockDefaultS
		if ab.NetClass == netclass.Hosting {
			limit = events.MaxBlockHostingS
		}
		return ab.Level == 1 && ab.DurationS <= limit
	}
	return ab.DurationS == events.BlockDurationS(ab.NetClass, ab.Level)
}
