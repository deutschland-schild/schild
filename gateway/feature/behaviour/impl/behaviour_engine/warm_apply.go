package behaviour_engine

import (
	"time"

	"github.com/deutschland-schild/schild/contract/config"
)

// ApplyWarm takes a page of the running state of another node into this
// engine's counters: it adds, or with raise brings up only what is below
// (see the top of this file). skip leaves a client key out (an address that
// was erased meanwhile). It decides nothing and writes no event. What does
// not parse or names something this node does not have is left out, lists
// are cut at their bounds and numbers at the bounds of the counts.
func (e *Engine) ApplyWarm(w *Warm, raise bool, skip func(Key) bool) {
	if w == nil {
		return
	}
	t := e.now()
	a := &warmApply{e: e, cfg: e.cfg.Load(), raise: raise, skip: skip, t: t, now: t.UnixNano(), sec: int64(time.Second)}
	a.applyLimits(w.Limits)
	a.applyClients(w.Clients)
	a.applySites(w.Sites)
	a.applyRoutes(w.Routes)
	a.applyAccounts(w.Accounts)
	for i := range cut(w.Waves, capacityWaves) {
		e.adoptWave(a.cfg, &w.Waves[i], a.t)
	}
}

// warmApply is the state of one ApplyWarm pass: the engine, its
// configuration, the bounds and the time the page is taken at.
type warmApply struct {
	e     *Engine
	cfg   *compiled
	raise bool
	skip  func(Key) bool
	t     time.Time
	now   int64
	sec   int64
}

// num bounds a count of a page: never negative, never above shareMaxN.
func (a *warmApply) num(v float64) float64 { return min(max(v, 0), shareMaxN) }

// key parses the client key of a page entry; false when it does not parse or
// was erased (skip).
func (a *warmApply) key(s string) (Key, bool) {
	k, ok := sharedKey(s)
	return k, ok && (a.skip == nil || !a.skip(k))
}

// size is the window of a scenario in nanoseconds.
func (a *warmApply) size(id string) int64 { return int64(a.cfg.thr[id].WindowS) * a.sec }

// count adds a count of the page to the own one: with raise only what is
// below the page's, else the sum within shareMaxN.
func (a *warmApply) count(own, theirs int) int {
	theirs = bounded(theirs)
	if a.raise {
		return max(own, theirs)
	}
	return min(own+theirs, shareMaxN)
}

// applyLimits takes the tokens used of the rate limits of the page.
func (a *warmApply) applyLimits(ws []WarmLimit) {
	byID := make(map[string]*Limit, len(a.cfg.limits))
	for _, l := range a.cfg.limits {
		byID[l.ID] = l
	}
	for _, wl := range cut(ws, warmMaxEntries) {
		l := byID[wl.Limit]
		k, ok := a.key(wl.Client)
		if !ok || l == nil || !(wl.Used > 0) {
			continue
		}
		// Never more than two bursts, as a count never brings a bucket
		// further below zero than one.
		used := min(wl.Used, 2*float64(l.Burst))
		a.e.buckets.with(bucketKey{k, l.count}, true, func(b *bucket) {
			if b.last == 0 {
				b.tokens, b.last = float64(l.Burst), a.now
			}
			b.tokens = min(float64(l.Burst), b.tokens+float64(max(a.now-b.last, 0))/1e9*l.rate)
			b.last = a.now
			if a.raise {
				b.tokens = min(b.tokens, float64(l.Burst)-used)
			} else {
				b.tokens = max(b.tokens-used, -float64(l.Burst))
			}
		})
	}
}

// applyClients takes the windows, the sketches and the ids of the clients of
// the page.
func (a *warmApply) applyClients(wcs []WarmClient) {
	login := a.cfg.thr[config.ScenarioLoginBruteforce]
	for i := range cut(wcs, warmMaxEntries) {
		wc := &wcs[i]
		k, ok := a.key(wc.Client)
		if !ok {
			continue
		}
		a.e.clients.with(k, true, func(s *clientState) {
			a.applyClient(s, wc, login)
		})
	}
}

// applyClient takes the state of one client of the page.
func (a *warmApply) applyClient(s *clientState, wc *WarmClient, login config.Thresholds) {
	now := a.now
	s.seen = now
	s.loginFast.take(now, int64(login.WindowS)*a.sec, a.num(wc.LoginFast), a.raise)
	s.loginSlow.take(now, int64(login.SlowWindowS)*a.sec, a.num(wc.LoginSlow), a.raise)
	s.loginN = a.count(s.loginN, wc.LoginN)
	s.crawl.take(now, a.size(config.ScenarioAggressiveCrawl), a.num(wc.Crawl), a.raise)
	a.applyClientUsers(s, wc.Users)
	a.applyClientProbes(s, wc.Probe, wc.ProbeW)
	a.applyClientWAF(s, wc.WAF, wc.WAFHits)
}

// applyClientUsers merges the registers of the client's user sketch, in a
// window of its own when the own one is over.
func (a *warmApply) applyClientUsers(s *clientState, users []byte) {
	if len(users) == 0 {
		return
	}
	if s.users == nil {
		s.users = &userSketch{h: newHLL(6)}
	}
	if s.users.start == 0 || a.now-s.users.start >= a.size(config.ScenarioCredentialStuffing) {
		s.users.start = a.now
		s.users.h.reset()
	}
	s.users.h.merge(users)
}

// applyClientProbes takes the probed paths of the client. The member keeps
// the sum of the weights, not one per path: a path new to this node weighs
// the average, rounded up.
func (a *warmApply) applyClientProbes(s *clientState, probes []uint32, probeW int) {
	ids := cut(probes, shareProbes)
	if len(ids) == 0 {
		return
	}
	if s.probe == nil {
		s.probe = &distinct[uint32]{}
	}
	each := min(max((bounded(probeW)+len(ids)-1)/len(ids), 1), probeWeight)
	for _, id := range ids {
		s.probe.add(a.now, a.size(config.ScenarioPathProbing), id, each, probeCapacity)
	}
}

// applyClientWAF takes the WAF rule ids and hits of the client.
func (a *warmApply) applyClientWAF(s *clientState, waf []int, hits int) {
	ids := cut(waf, shareWAF)
	if len(ids) == 0 && hits <= 0 {
		return
	}
	if s.waf == nil {
		s.waf = &distinct[int]{}
	}
	for _, id := range ids {
		s.waf.add(a.now, a.size(config.ScenarioWAFRepeat), id, 1, wafCapacity)
	}
	if s.waf.start != 0 {
		s.waf.hits = a.count(s.waf.hits, hits)
	}
}

// applySites takes the crawl window, baseline and sketches of the websites
// of the page.
func (a *warmApply) applySites(wss []WarmSite) {
	for i := range cut(wss, capacitySites) {
		ws := &wss[i]
		s := a.e.site(ws.Host)
		if s == nil {
			continue
		}
		s.mu.Lock()
		a.applySite(s, ws)
		s.mu.Unlock()
	}
}

// applySite takes the state of one website of the page. What a website's
// normal is was learned over days: a node that has none takes the member's,
// a node that has one keeps it.
func (a *warmApply) applySite(s *siteState, ws *WarmSite) {
	if s.start == 0 {
		s.start = a.now
	}
	if v := a.num(ws.Crawl); a.raise {
		s.total = max(s.total, v)
	} else {
		s.total += v
	}
	if s.baseline == 0 && ws.Baseline > 0 {
		s.baseline = a.num(ws.Baseline)
	}
	s.clients.merge(ws.Clients)
	if len(ws.Users) > 0 {
		if s.users.start == 0 || a.now-s.users.start >= a.size(config.ScenarioCredentialStuffing) {
			s.users.start = a.now
			s.users.h.reset()
		}
		s.users.h.merge(ws.Users)
	}
}

// applyRoutes takes the route_wave state of the routes of the page.
func (a *warmApply) applyRoutes(wrs []WarmRoute) {
	rt := a.cfg.dist.thr[config.DetectorRouteWave]
	for i := range cut(wrs, capacityRoutes) {
		wr := &wrs[i]
		if !a.e.knownHost(wr.Host) || !a.cfg.knownRoute(wr.Route) {
			continue
		}
		a.e.d.routes.with(wr.Host+"|"+wr.Route, true, func(s *routeState) {
			a.applyRoute(s, wr, rt)
		})
	}
}

// applyRoute takes the state of one route of the page: the counts, the
// senders sketch and the baseline when this node has learned none.
func (a *warmApply) applyRoute(s *routeState, wr *WarmRoute, rt config.DetectorThresholds) {
	s.roll(a.now, rt)
	s.lastSeen = a.now
	if a.raise {
		s.failures, s.successes, s.newSenders = max(s.failures, a.num(wr.Failed)), max(s.successes, a.num(wr.Passed)), max(s.newSenders, a.num(wr.New))
	} else {
		s.failures, s.successes, s.newSenders = s.failures+a.num(wr.Failed), s.successes+a.num(wr.Passed), s.newSenders+a.num(wr.New)
	}
	s.senders.merge(wr.Senders)
	if s.windows == 0 && wr.Windows > 0 {
		s.baseline, s.windows = a.num(wr.Baseline), bounded(wr.Windows)
	}
}

// applyAccounts takes the account_wave state of the accounts of the page.
func (a *warmApply) applyAccounts(was []WarmAccount) {
	if a.cfg.dist.mode[config.DetectorAccountWave] == config.DistributedOff {
		return
	}
	win := int64(a.cfg.dist.thr[config.DetectorAccountWave].WindowS) * a.sec
	for i := range cut(was, warmMaxEntries) {
		wa := &was[i]
		a.e.d.accounts.with(wa.User, true, func(acc *accountState) {
			a.applyAccount(acc, wa, win)
		})
	}
}

// applyAccount takes the state of one account of the page: its failed
// attempts and senders, and the wait while it still counts as attacked.
func (a *warmApply) applyAccount(acc *accountState, wa *WarmAccount, win int64) {
	if acc.start == 0 || a.now-acc.start >= win {
		acc.start, acc.failures, acc.nSenders = a.now, 0, 0
	}
	acc.lastSeen = a.now
	acc.failures = a.count(acc.failures, wa.Failed)
	for _, x := range cut(wa.Senders, len(acc.senders)) {
		acc.addSender(x)
	}
	if wa.FlaggedMS > 0 {
		until := a.now + min(wa.FlaggedMS*int64(time.Millisecond), int64(warmMaxFlagged), win)
		acc.flagged = max(acc.flagged, until)
		acc.attempts = min(max(acc.attempts, bounded(wa.Attempts)), 64)
		acc.next = max(acc.next, a.now+int64(a.cfg.dist.accountWait(acc.attempts)))
	}
}
