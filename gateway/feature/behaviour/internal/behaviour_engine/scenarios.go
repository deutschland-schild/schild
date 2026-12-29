package behaviour_engine

import (
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/msg"
	event_log "github.com/deutschland-schild/schild/gateway/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/lib/redact"
)

// window is a sliding-window counter approximated by two fixed windows.
type window struct {
	start     int64 // unix nanos of the current window
	cur, prev float32
}

func (w *window) roll(now, size int64) {
	if w.start == 0 {
		w.start = now
		return
	}
	switch k := (now - w.start) / size; {
	case k == 1:
		w.prev, w.cur, w.start = w.cur, 0, w.start+size
	case k > 1:
		w.prev, w.cur, w.start = 0, 0, now
	}
}

func (w *window) add(now, size int64, n float32) float64 {
	w.roll(now, size)
	w.cur += n
	frac := float64(now-w.start) / float64(size)
	return float64(w.prev)*(1-frac) + float64(w.cur)
}

// distinct counts distinct ids (with weights) in a fixed window. Beyond its
// capacity new ids still add their weight without de-duplication.
type distinct[T comparable] struct {
	start  int64
	n      int
	ids    []T
	weight int
	hits   int    // requests in this window (waf_repeat)
	last   string // route shown in the hit (redacted path)
}

func (d *distinct[T]) add(now, size int64, id T, w, capacity int) int {
	if d.start == 0 || now-d.start >= size {
		d.start, d.n, d.weight, d.hits = now, 0, 0, 0
		d.ids = d.ids[:0]
	}
	for _, x := range d.ids {
		if x == id {
			return d.weight
		}
	}
	if len(d.ids) < capacity {
		d.ids = append(d.ids, id)
	}
	d.weight += w
	return d.weight
}

// userExact is how many distinct user names a userSketch counts one by one
// before it falls back to the estimate of its HyperLogLog sketch.
const userExact = 32

// userSketch counts the distinct user names of one window.
//
// Up to userExact names it counts exactly: it keeps 16 bits of the keyed
// hash of each distinct name. A HyperLogLog sketch alone is too coarse at a
// threshold of 10: its estimate for 9 names in 64 registers is 9.7 when no
// two names share a register (in 55 % of the cases), which rounds to 10, so
// a client was blocked one name under the threshold. 16 bits of a keyed hash name
// no user: 65 536 values stand for every possible name, the key is random
// per process or per group, and the values live in memory for one window.
// Two of 32 names share their 16 bits in 0.8 % of the cases; the count is
// then one too low, never too high. Over userExact names the sketch answers.
type userSketch struct {
	start int64
	h     *hll
	small []uint16
	over  bool
}

type clientState struct {
	seen      int64
	loginFast window
	loginSlow window
	loginN    int
	users     *userSketch
	probe     *distinct[uint32]
	crawl     window
	waf       *distinct[int]
	lastHit   [5]int64
}

type siteState struct {
	mu       sync.Mutex
	users    userSketch
	lastHit  int64
	start    int64
	total    float64
	clients  *hll
	baseline float64
}

func scenarioIndex(id string) int {
	for i, s := range config.ScenarioIDs {
		if s == id {
			return i
		}
	}
	return 0
}

type trigger struct {
	scenario  string
	count     int
	threshold int
	window    int
	route     string
	preset    string
	baseline  float64
	exempt    string
}

const (
	probeCapacity = 64
	wafCapacity   = 16
)

// Observe feeds a finished request into the scenarios: the distributed
// detectors, the per-client scenarios and the site-wide credential stuffing.
func (e *Engine) Observe(r *Request, o Outcome) {
	key, bits := KeyOf(r.IP)
	if !key.IsValid() {
		return
	}
	c := e.cfg.Load()
	e.observeDistributed(c, r, o, key)
	now := r.Time.UnixNano()
	h := host(r.Host)
	f := observeFlagsOf(r, o, c)
	if !f.any() {
		return
	}
	var site *siteState
	if f.crawl || (f.loginFailed && o.HasUser) {
		site = e.site(h)
	}
	var baseline float64
	if f.crawl && site != nil {
		baseline = site.observeCrawl(now, int64(c.thr[config.ScenarioAggressiveCrawl].WindowS)*int64(time.Second), hashKey(key))
	}
	if sh := e.share.Load(); sh != nil {
		e.noteShared(sh, r, o, key, h, site != nil, f.loginFailed, f.probing, f.crawl, f.waf)
	}
	trig := e.observeClient(c, r, o, key, f, baseline, now)
	if f.loginFailed && o.HasUser && site != nil {
		e.observeSiteUsers(r, c, site, f.login, o.UserHash)
	}
	for _, t := range trig {
		e.fire(r, c, key, bits, t)
	}
}

// observeFlags is what one request means to the scenarios: a failed login
// (with the login route of the request), a probe, a crawl request or a WAF
// hit.
type observeFlags struct {
	login       *loginRoute
	loginFailed bool
	probing     bool
	crawl       bool
	waf         bool
}

// isProbing reports whether a request counts towards path_probing: the app
// answered 404 or 403, or the WAF stopped a known scanner path before the app
// saw it (the CRS blocks /.env and /.git/ itself). Other paths the WAF stops
// count for waf_repeat only.
func isProbing(r *Request, o Outcome) bool {
	if isStatic(r.Path) {
		return false
	}
	if o.Forwarded {
		return o.Response.Status == 404 || o.Response.Status == 403
	}
	return len(o.WAFRules) > 0 && isProbePath(r.Path)
}

// observeFlagsOf says what one request means to the scenarios: a failed
// login (of an enabled preset), a probe, a crawl request or a WAF hit.
func observeFlagsOf(r *Request, o Outcome, c *compiled) (f observeFlags) {
	if o.Forwarded {
		f.login = c.loginOf(r)
	}
	f.loginFailed = f.login != nil && f.login.Failed(o.Response)
	f.probing = isProbing(r, o)
	f.crawl = (r.Method == "GET" || r.Method == "HEAD") && !isStatic(r.Path)
	f.waf = len(o.WAFRules) > 0
	return f
}

func (f observeFlags) any() bool { return f.loginFailed || f.probing || f.crawl || f.waf }

// observeClient counts one request in the per-client scenario state and
// returns the scenarios that reached their threshold (within cooldown and
// not off). It only touches the client's own entry.
func (e *Engine) observeClient(c *compiled, r *Request, o Outcome, key Key, f observeFlags, baseline float64, now int64) []trigger {
	var trig []trigger
	e.clients.with(key, true, func(s *clientState) {
		s.seen = now
		hit := func(id string, t trigger) {
			i := scenarioIndex(id)
			if c.mode[id] == config.BehaviourOff || now-s.lastHit[i] < int64(cooldown) {
				return
			}
			s.lastHit[i] = now
			t.scenario = id
			trig = append(trig, t)
		}
		if f.loginFailed {
			c.hitLoginScenarios(s, o, f.login, now, hit)
		}
		if f.probing {
			c.hitProbeScenario(s, r, now, hit)
		}
		if f.crawl {
			c.hitCrawlScenario(s, r, baseline, now, hit)
		}
		if f.waf {
			c.hitWAFScenario(s, r, o, now, hit)
		}
	})
	return trig
}

// hitLoginScenarios counts the login brute force of one client (fast and
// slow window) and, with a user name, the distinct user names of credential
// stuffing.
func (c *compiled) hitLoginScenarios(s *clientState, o Outcome, lr *loginRoute, now int64, hit func(string, trigger)) {
	t := c.thr[config.ScenarioLoginBruteforce]
	fast := s.loginFast.add(now, int64(t.WindowS)*int64(time.Second), 1)
	slow := s.loginSlow.add(now, int64(t.SlowWindowS)*int64(time.Second), 1)
	s.loginN++
	switch {
	case fast >= float64(t.Count)-1e-9:
		hit(config.ScenarioLoginBruteforce, trigger{count: int(fast + 0.5), threshold: t.Count, window: t.WindowS, route: lr.Path, preset: lr.Preset})
	case t.SlowCount > 0 && slow >= float64(t.SlowCount)-1e-9:
		hit(config.ScenarioLoginBruteforce, trigger{count: int(slow + 0.5), threshold: t.SlowCount, window: t.SlowWindowS, route: lr.Path, preset: lr.Preset})
	}
	if o.HasUser {
		ct := c.thr[config.ScenarioCredentialStuffing]
		if s.users == nil {
			s.users = &userSketch{h: newHLL(6)}
		}
		n := s.users.add(now, int64(ct.WindowS)*int64(time.Second), o.UserHash)
		if n >= ct.Count {
			hit(config.ScenarioCredentialStuffing, trigger{count: n, threshold: ct.Count, window: ct.WindowS, route: lr.Path, preset: lr.Preset})
		}
	}
}

// hitProbeScenario counts the distinct 404/403 paths of one client.
func (c *compiled) hitProbeScenario(s *clientState, r *Request, now int64, hit func(string, trigger)) {
	t := c.thr[config.ScenarioPathProbing]
	if s.probe == nil {
		s.probe = &distinct[uint32]{}
	}
	w := 1
	p := redact.Path(r.Path)
	if isProbePath(r.Path) {
		w = probeWeight
		s.probe.last = p
	} else if s.probe.last == "" {
		s.probe.last = p
	}
	n := s.probe.add(now, int64(t.WindowS)*int64(time.Second), uint32(hashString(r.Path)), w, probeCapacity)
	if n >= t.Count {
		hit(config.ScenarioPathProbing, trigger{count: n, threshold: t.Count, window: t.WindowS, route: s.probe.last})
		s.probe.last = ""
	}
}

// hitCrawlScenario counts the non-static requests of one client against the
// site baseline; a search bot that does not prove itself is only observed.
func (c *compiled) hitCrawlScenario(s *clientState, r *Request, baseline float64, now int64, hit func(string, trigger)) {
	t := c.thr[config.ScenarioAggressiveCrawl]
	n := s.crawl.add(now, int64(t.WindowS)*int64(time.Second), 1)
	thr := max(float64(t.Count), t.BaselineFactor*baseline)
	if n >= thr {
		tg := trigger{count: int(n + 0.5), threshold: int(thr + 0.5), window: t.WindowS, route: redact.Path(r.Path), baseline: baseline}
		if claimsSearchBot(r.UserAgent) && !r.BotImpersonator {
			tg.exempt = reasonUnverifiedBot
		}
		hit(config.ScenarioAggressiveCrawl, tg)
	}
}

// hitWAFScenario counts the WAF rule ids of one client over at least two
// requests (one request that matches several CRS rules is no repeat).
func (c *compiled) hitWAFScenario(s *clientState, r *Request, o Outcome, now int64, hit func(string, trigger)) {
	t := c.thr[config.ScenarioWAFRepeat]
	if s.waf == nil {
		s.waf = &distinct[int]{}
	}
	var n int
	for _, id := range o.WAFRules {
		n = s.waf.add(now, int64(t.WindowS)*int64(time.Second), id, 1, wafCapacity)
	}
	s.waf.hits++
	if n >= t.Count && s.waf.hits >= 2 {
		hit(config.ScenarioWAFRepeat, trigger{count: n, threshold: t.Count, window: t.WindowS, route: redact.Path(r.Path)})
	}
}

func (u *userSketch) add(now, size int64, x uint64) int {
	if u.start == 0 || now-u.start >= size {
		u.start = now
		u.h.reset()
		u.small, u.over = u.small[:0], false
	}
	u.h.add(x)
	if !u.over {
		// The sketch takes the top bits of the hash for its register and
		// the bits after them for its rank; the lowest 16 are free.
		t := uint16(x)
		if !slices.Contains(u.small, t) {
			if len(u.small) < userExact {
				u.small = append(u.small, t)
			} else {
				u.over = true
			}
		}
		if !u.over {
			return len(u.small)
		}
	}
	// More than userExact names: the estimate, and never less than what was
	// counted one by one.
	return max(int(u.h.estimate()+0.5), userExact+1)
}

func (e *Engine) site(h string) *siteState {
	if e.KnownHost != nil && !e.KnownHost(h) {
		return nil
	}
	e.sitesMu.Lock()
	defer e.sitesMu.Unlock()
	s := e.sites[h]
	if s == nil {
		if len(e.sites) >= capacitySites {
			for k := range e.sites {
				delete(e.sites, k)
				break
			}
		}
		s = &siteState{users: userSketch{h: newHLL(10)}, clients: newHLL(10)}
		e.sites[h] = s
	}
	return s
}

// observeCrawl counts a non-static request for the site baseline: requests
// per active client per window, smoothed over windows.
func (s *siteState) observeCrawl(now, size int64, client uint64) float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.start == 0 {
		s.start = now
	}
	if now-s.start >= size {
		if n := s.clients.estimate(); n >= 5 {
			per := s.total / n
			if s.baseline == 0 {
				s.baseline = per
			} else {
				s.baseline = 0.9*s.baseline + 0.1*per
			}
		}
		s.start, s.total = now, 0
		s.clients.reset()
	}
	s.total++
	s.clients.add(client)
	return s.baseline
}

// observeSiteUsers: distinct user names of failed logins across the whole
// site (credential stuffing from a pool of addresses). Observed only: there
// is no single client to act on.
func (e *Engine) observeSiteUsers(r *Request, c *compiled, s *siteState, lr *loginRoute, uh uint64) {
	t := c.thr[config.ScenarioCredentialStuffing]
	mode := c.mode[config.ScenarioCredentialStuffing]
	now := r.Time.UnixNano()
	s.mu.Lock()
	n := s.users.add(now, int64(t.WindowS)*int64(time.Second), uh)
	thr := t.Count * siteStuffingFactor
	fire := mode != config.BehaviourOff && n >= thr && now-s.lastHit >= int64(cooldown)
	if fire {
		s.lastHit = now
	}
	s.mu.Unlock()
	if !fire {
		return
	}
	e.stats.add("hit:"+config.ScenarioCredentialStuffing, r.Time, 1)
	if e.Sink.Emit == nil {
		return
	}
	d := events.BehaviourTriggeredData{Scenario: config.ScenarioCredentialStuffing, Scope: "site", Host: trim(r.Host, 253), Route: lr.Path, Preset: lr.Preset,
		Count: n, Threshold: thr, WindowS: t.WindowS, Mode: mode, Action: actionDetect, Reason: reasonSiteScope}
	e.Sink.Emit("", events.BehaviourTriggered, r.Time, d, event_log.Index{Host: d.Host, Path: d.Route, Outcome: actionDetect,
		Summary: "behaviour credential_stuffing site detect"})
}

// fire applies the ladder to one hit and records it.
func (e *Engine) fire(r *Request, c *compiled, key Key, bits int, t trigger) {
	mode := c.mode[t.scenario]
	if c.observe {
		mode = config.BehaviourDetect // the gateway observes: count only
	}
	exempt := t.exempt
	switch {
	case r.Allowlisted || r.WebsiteAllowlisted || r.TrustedProxy:
		exempt = reasonAllowlisted
	case excepted(r, decisions.AnyBehaviour) || excepted(r, decisions.Behaviour(t.scenario)):
		exempt = reasonReleased
	}
	action, would, reason := decide(mode, r.Client.Geo.NetClass, exempt)
	if action != actionDetect && c.learning(r.Time) {
		// Learning period (FEAT-05 "all scenarios in observe for 14 days",
		// ADR-0014): a scenario the operator set to block
		// acts only after the learning period, like the distributed detectors.
		// Until then it records what it would have done. The event keeps
		// the configured mode, with reason learning (v0.4 addendum
		// 2026-10-28). Rate limits never get here: they act from day 0.
		action, reason = actionDetect, reasonLearning
	}
	id := msg.NewID()
	d := events.BehaviourTriggeredData{Scenario: t.scenario, Scope: "client", KeyBits: bits, Host: trim(r.Host, 253), Route: trim(t.route, 512), Preset: t.preset,
		Count: t.count, Threshold: max(t.threshold, 1), WindowS: max(t.window, 1), Baseline: round2(t.baseline), Mode: mode, Action: action, WouldAction: would, Reason: reason}
	cl := r.Client
	d.Client = &cl
	if action == actionBlock {
		if !e.blockHit(r, key, bits, t, id, &d) {
			return
		}
	}
	e.stats.add("hit:"+t.scenario, r.Time, 1)
	if action == actionDetect && would == actionBlock {
		e.stats.add("would:"+t.scenario, r.Time, 1)
	}
	if e.Sink.Emit == nil {
		return
	}
	e.Sink.Emit(id, events.BehaviourTriggered, r.Time, d, event_log.Index{IP: cl.IP, Country: cl.Geo.Country, ASN: cl.Geo.ASN, Method: r.Method, Host: d.Host, Path: d.Route,
		Outcome: action, Incident: d.Incident, Summary: "behaviour " + t.scenario + " " + action})
}

// blockHit sets the block of one hit into the block table (a step up the
// ladder within repeatMemory), keeps long blocks for a restart and notes the
// incident. ok is false when the client key is already blocked, so nothing is
// recorded.
func (e *Engine) blockHit(r *Request, key Key, bits int, t trigger, id string, d *events.BehaviourTriggeredData) bool {
	nc := r.Client.Geo.NetClass
	now := r.Time.UnixNano()
	// The number is drawn before the table is locked, because on a node
	// of a group the draw looks into its stores; and only for a client
	// that is not blocked, so a request of a blocked client reads none.
	blocked := false
	e.blocks.with(key, false, func(b *blockState) { blocked = b != nil && b.until > now })
	if blocked {
		return false
	}
	incident := e.NewIncident()
	var level int
	var until time.Time
	var dur time.Duration
	created := false
	e.blocks.with(key, true, func(b *blockState) {
		if b.until > now {
			return // already blocked
		}
		level = 1
		if b.lastUntil != 0 && now-b.lastUntil < int64(repeatMemory) {
			level = min(b.ladderLevel()+1, len(events.Ladder(nc)))
		}
		dur = blockDuration(nc, level)
		until = r.Time.Truncate(time.Second).Add(dur)
		*b = blockState{until: until.UnixNano(), lastUntil: until.UnixNano(), level: level, source: decisions.Behaviour(t.scenario), incident: incident, eventID: id, started: now,
			netClass: nc, persisted: dur > persistOver}
		created = true
	})
	if !created {
		return false
	}
	d.Level, d.Until, d.Incident = level, until.UTC().Format("2006-01-02T15:04:05Z"), incident
	d.DurationS = int(dur / time.Second)
	if dur > persistOver {
		ab := events.ActiveBlock{ClientKey: key.Addr().String(), KeyBits: bits, NetClass: nc, Source: decisions.Behaviour(t.scenario), Level: level,
			DurationS: d.DurationS, Since: r.Time.UTC().Truncate(time.Second).Format(time.RFC3339), Until: d.Until, Incident: incident}
		e.keepLong(key, ab, id, false)
	}
	if e.Sink.Incident != nil {
		e.Sink.Incident(Incident{Incident: incident, EventID: id, Time: r.Time.UTC(), IP: r.Client.IP, Host: r.Host,
			Reason: fmt.Sprintf("behaviour %s: %d in %d s (step %d, %s)", t.scenario, t.count, t.window, level, durationText(dur)), Source: decisions.Behaviour(t.scenario)})
	}
	return true
}

func round2(v float64) float64 { return float64(int64(v*100+0.5)) / 100 }
