package behaviour_engine

import (
	"time"

	"github.com/deutschland-schild/schild/contract/config"
)

// Adding what the detectors of the other nodes of a group counted to this
// node's aggregates (shared_dist.go): every kind of count is merged alone,
// the sender hashes share one budget of the message.

// distApply is the state of one applyDist pass: the engine and config it
// applies to, the time it runs at, and the sender budget shared between the
// detectors of the message.
type distApply struct {
	e      *Engine
	c      *compiled
	now    time.Time
	n      int64
	budget int
}

// senders cuts the sender hashes of one target to the per-target bound and
// what is left of the budget of the message.
func (a *distApply) senders(xs []uint64) []uint64 {
	xs = cut(xs, min(shareDistSenders, a.budget))
	a.budget -= len(xs)
	return xs
}

// applyDist adds what the detectors of another node counted to this node's
// aggregates. It decides nothing and writes no event; waves another node
// detected are held here under their id.
func (e *Engine) applyDist(c *compiled, dc *DistCounts) {
	if dc == nil {
		return
	}
	now := e.now()
	a := &distApply{e: e, c: c, now: now, n: now.UnixNano(), budget: shareDistBudget}
	a.routes(dc.Routes)
	a.shapes(dc.Shapes)
	a.fps(dc.FPs)
	a.accounts(dc.Accounts)
	for i := range cut(dc.Waves, shareDistWaves) {
		e.adoptWave(c, &dc.Waves[i], now)
	}
}

// routes adds the attempts another node counted on a route (route_wave,
// inconsistency).
func (a *distApply) routes(cs []RouteCount) {
	rt, it := a.c.dist.thr[config.DetectorRouteWave], a.c.dist.thr[config.DetectorInconsistency]
	for i := range cut(cs, shareDistEntries) {
		rc := &cs[i]
		if !a.e.knownHost(rc.Host) || !knownRoute(a.c, rc.Route) {
			continue
		}
		ss := a.senders(rc.Senders)
		a.e.d.routes.with(rc.Host+"|"+rc.Route, true, func(s *routeState) {
			s.roll(a.n, rt)
			s.lastSeen = a.n
			for _, x := range ss {
				s.senders.add(x)
			}
			s.newSenders += float64(bounded(rc.New))
			s.successes += float64(bounded(rc.Passed))
			s.failures += float64(bounded(rc.Failed))
			incAll := bounded(rc.IncAll)
			if s.incStart == 0 || a.n-s.incStart >= int64(it.WindowS)*int64(time.Second) {
				s.incStart, s.incFails, s.incAll = a.n, 0, 0
			}
			s.incAll += incAll
			s.incFails += min(bounded(rc.IncFailed), incAll)
		})
	}
}

// shapes adds the senders another node saw of a request shape (shape_wave).
func (a *distApply) shapes(cs []ShapeCount) {
	if a.c.dist.mode[config.DetectorShapeWave] == config.DistributedOff {
		return
	}
	t := a.c.dist.thr[config.DetectorShapeWave]
	for i := range cut(cs, shareDistEntries) {
		sc := &cs[i]
		if sc.Sig == "" || len(sc.Sig) > shareDistText {
			continue
		}
		ss := a.senders(sc.Senders)
		a.e.d.shapes.with(sc.Sig, true, func(s *shapeState) {
			a.rollSketch(&s.start, t.WindowS, &s.senders, nil)
			s.lastSeen = a.n
			for _, x := range ss {
				s.senders.add(x)
			}
		})
	}
}

// fps adds the senders and user agents another node saw of a fingerprint on
// a route (fingerprint_cluster).
func (a *distApply) fps(cs []FPCount) {
	if a.c.dist.mode[config.DetectorFingerprintCluster] == config.DistributedOff {
		return
	}
	t := a.c.dist.thr[config.DetectorFingerprintCluster]
	for i := range cut(cs, shareDistEntries) {
		fc := &cs[i]
		if fc.FP == "" || len(fc.FP) > shareDistText || !a.e.knownHost(fc.Host) || !knownRoute(a.c, fc.Route) {
			continue
		}
		ss := a.senders(fc.Senders)
		a.e.d.fps.with(fc.FP+"|"+fc.Host+"|"+fc.Route, true, func(s *fpState) {
			a.rollSketch(&s.start, t.WindowS, &s.senders, &s.uas)
			s.lastSeen = a.n
			for _, x := range ss {
				s.senders.add(x)
			}
			addUAs(&s.uas, cut(fc.UAs, shareDistUAs))
		})
	}
}

// accounts adds the failed attempts another node counted on an account
// (account_wave) and lets an attacked account keep waiting.
func (a *distApply) accounts(cs []AccountCount) {
	if a.c.dist.mode[config.DetectorAccountWave] == config.DistributedOff {
		return
	}
	t := a.c.dist.thr[config.DetectorAccountWave]
	size := int64(t.WindowS) * int64(time.Second)
	for i := range cut(cs, shareDistEntries) {
		ac := &cs[i]
		ss := a.senders(ac.Senders)
		failed := bounded(ac.Failed)
		a.e.d.accounts.with(ac.User, true, func(s *accountState) {
			if s.start == 0 || a.n-s.start >= size {
				s.start, s.failures, s.nSenders = a.n, 0, 0
			}
			s.lastSeen = a.n
			s.failures += failed
			for _, x := range ss {
				s.addSender(x)
			}
			if s.flagged > a.n || ac.Flagged {
				// An attacked account waits for the group: the attempts
				// on the other nodes double the wait here too.
				s.attempts = min(s.attempts+max(failed, 1), 64)
				s.next = a.n + int64(a.c.dist.accountWait(s.attempts))
				s.flagged = a.n + size
			}
		})
	}
}

// rollSketch starts a new window of windowS seconds when the current one is
// missing or over: the sender sketch starts empty (made when missing) and
// the user agents of a fingerprint (uas, nil for a shape) are dropped.
func (a *distApply) rollSketch(start *int64, windowS int, h **hll, uas *[]uint32) {
	roll := *start == 0 || a.n-*start >= int64(windowS)*int64(time.Second)
	if *h == nil {
		*h = newHLL(6)
	}
	if !roll {
		return
	}
	*start = a.n
	(*h).reset()
	if uas != nil {
		*uas = (*uas)[:0]
	}
}

// addUAs adds user agents to the list of a fingerprint, within its bound.
func addUAs(list *[]uint32, uas []uint32) {
uas:
	for _, ua := range uas {
		for _, x := range *list {
			if x == ua {
				continue uas
			}
		}
		if len(*list) < 16 {
			*list = append(*list, ua)
		}
	}
}
