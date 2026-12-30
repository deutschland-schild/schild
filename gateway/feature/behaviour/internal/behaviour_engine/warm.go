package behaviour_engine

import (
	"time"

	"github.com/deutschland-schild/schild/contract/config"
)

// A node of a group that starts knows nothing of what the group counted in
// the windows that are still open: the per-second counts of shared.go tell
// it only what comes after. A client four failed logins into a window of
// five would get a fresh allowance on it. So before it serves, a starting
// node takes the running state from one member (ADR-0010): the tokens
// used of every rate limit, what the scenarios count per client and per
// website, what the detectors of distributed attacks hold per route and
// account and have learned, and the waves that run.
//
// The state is a snapshot at one moment, the counts that follow are what
// was counted after their last word. They do not join exactly: what the
// member counted and had not told yet is in the snapshot and comes again
// with its next word, and a count a third node told both the member and the
// starting node is on both sides. A first pass therefore adds (ApplyWarm
// with raise false) and errs on counting about a second of the group twice;
// a second pass a few seconds later only raises what is below the member's
// state (raise true) and adds nothing twice: it brings what was counted
// while the others did not tell the starting node yet. Sets and sketches
// (probed paths, rule ids, user names, senders) join by union and are exact
// either way. A counter taken over starts a window of its own on the node,
// so it lasts at most one window longer than on the member. Nothing here
// decides or writes an event.
//
// Like the counts, the state holds client addresses in memory and on the
// wire between members only.

// Warm is one page of the running state of a node.
type Warm struct {
	Limits   []WarmLimit   `json:"limits,omitempty"`
	Clients  []WarmClient  `json:"clients,omitempty"`
	Sites    []WarmSite    `json:"sites,omitempty"`
	Routes   []WarmRoute   `json:"routes,omitempty"`
	Accounts []WarmAccount `json:"accounts,omitempty"`
	Waves    []WaveNote    `json:"waves,omitempty"`
}

// WarmLimit: the tokens one client key has used of one rate limit, now.
type WarmLimit struct {
	Client string  `json:"client"`
	Limit  string  `json:"limit"`
	Used   float64 `json:"used"`
}

// WarmClient: what the scenarios hold of one client key within their
// windows. Users are the registers of the sketch of user names.
type WarmClient struct {
	Client    string   `json:"client"`
	LoginFast float64  `json:"login_fast,omitempty"`
	LoginSlow float64  `json:"login_slow,omitempty"`
	LoginN    int      `json:"login_n,omitempty"`
	Users     []byte   `json:"users,omitempty"`
	Probe     []uint32 `json:"probe,omitempty"`
	ProbeW    int      `json:"probe_w,omitempty"`
	Crawl     float64  `json:"crawl,omitempty"`
	WAF       []int    `json:"waf,omitempty"`
	WAFHits   int      `json:"waf_hits,omitempty"`
}

// WarmSite: the crawl window of a website, its learned baseline and the
// sketches of its clients and of the user names of failed logins.
type WarmSite struct {
	Host     string  `json:"host"`
	Crawl    float64 `json:"crawl,omitempty"`
	Baseline float64 `json:"baseline,omitempty"`
	Clients  []byte  `json:"clients,omitempty"`
	Users    []byte  `json:"users,omitempty"`
}

// WarmRoute: the window of one route (route_wave) and what was learned of
// it: the baseline and over how many windows.
type WarmRoute struct {
	Host     string  `json:"host"`
	Route    string  `json:"route"`
	Failed   float64 `json:"failed,omitempty"`
	Passed   float64 `json:"passed,omitempty"`
	New      float64 `json:"new,omitempty"`
	Baseline float64 `json:"baseline,omitempty"`
	Windows  int     `json:"windows,omitempty"`
	Senders  []byte  `json:"senders,omitempty"`
}

// WarmAccount: failed attempts on one account (account_wave); FlaggedMS:
// for how long it still counts as attacked.
type WarmAccount struct {
	User      uint64   `json:"user"`
	Failed    int      `json:"failed,omitempty"`
	Senders   []uint64 `json:"senders,omitempty"`
	FlaggedMS int64    `json:"flagged_ms,omitempty"`
	Attempts  int      `json:"attempts,omitempty"`
}

// Bounds of a page and of what a node takes of one.
const (
	// warmPageEntries is about how many entries one page holds: a page ends
	// after the shard that reaches it.
	warmPageEntries = 2000
	// warmMaxEntries bounds each list of a page a node takes: one shard of
	// the largest table and the page before it.
	warmMaxEntries = 4 * warmPageEntries
	warmMaxFlagged = 24 * time.Hour
)

// The steps of the cursor: one shard of a table each, then the websites and
// the waves.
const (
	warmBuckets  = 0
	warmClients  = warmBuckets + shards
	warmSites    = warmClients + shards
	warmRoutes   = warmSites + 1
	warmAccounts = warmRoutes + shards
	warmWaves    = warmAccounts + shards
	warmEnd      = warmWaves + 1
)

func (w *Warm) entries() int {
	return len(w.Limits) + len(w.Clients) + len(w.Sites) + len(w.Routes) + len(w.Accounts) + len(w.Waves)
}

// value is the sliding count of the window now.
func (w *window) value(now, size int64) float64 {
	if w.start == 0 || size <= 0 {
		return 0
	}
	w.roll(now, size)
	frac := float64(now-w.start) / float64(size)
	return float64(w.prev)*(1-frac) + float64(w.cur)
}

// take adds v to the window, or with raise only what the window is below v.
func (w *window) take(now, size int64, v float64, raise bool) {
	if v <= 0 || size <= 0 {
		return
	}
	if raise {
		v -= w.value(now, size)
		if v <= 0 {
			return
		}
	}
	w.add(now, size, float32(v))
}

func (h *hll) registers() []byte { return append([]byte(nil), h.reg...) }

// merge is the union with the sketch of the same size these registers come
// from; anything else is left out.
func (h *hll) merge(reg []byte) {
	if len(reg) != len(h.reg) {
		return
	}
	for i, r := range reg {
		if r > h.reg[i] && r <= 64 {
			h.reg[i] = r
		}
	}
}

func (h *hll) blank() bool {
	for _, r := range h.reg {
		if r != 0 {
			return false
		}
	}
	return true
}

// WarmPage returns the running state from cursor on (0: the start), about
// warmPageEntries entries, and the cursor of the page after it; next below
// zero: this was the last. Entries that hold nothing within their windows
// are left out.
func (e *Engine) WarmPage(cursor int) (page *Warm, next int) {
	page = &Warm{}
	if cursor < 0 || cursor >= warmEnd {
		return page, -1
	}
	cfg := e.cfg.Load()
	p := &warmPage{e: e, cfg: cfg, now: e.now().UnixNano(), sec: int64(time.Second), limits: cfg.limitByCount()}
	for ; cursor < warmEnd && page.entries() < warmPageEntries; cursor++ {
		p.collect(page, cursor)
	}
	if cursor >= warmEnd {
		return page, -1
	}
	return page, cursor
}

// warmPage is the state of one WarmPage pass: the engine, its configuration
// and the time the page is taken at.
type warmPage struct {
	e      *Engine
	cfg    *compiled
	now    int64
	sec    int64
	limits map[uint32]*Limit
}

// limitByCount maps the count number of every compiled limit to the limit.
func (c *compiled) limitByCount() map[uint32]*Limit {
	limits := make(map[uint32]*Limit, len(c.limits))
	for _, l := range c.limits {
		limits[l.count] = l
	}
	return limits
}

// size is the window of a scenario in nanoseconds.
func (p *warmPage) size(id string) int64 { return int64(p.cfg.thr[id].WindowS) * p.sec }

// collect adds the entries of the table of one cursor step to the page.
func (p *warmPage) collect(page *Warm, cursor int) {
	switch {
	case cursor < warmClients:
		p.collectLimits(page, cursor-warmBuckets)
	case cursor < warmSites:
		p.collectClients(page, cursor-warmClients)
	case cursor == warmSites:
		p.collectSites(page)
	case cursor < warmAccounts:
		p.collectRoutes(page, cursor-warmRoutes)
	case cursor < warmWaves:
		p.collectAccounts(page, cursor-warmAccounts)
	default:
		p.collectWaves(page)
	}
}

// collectLimits adds the tokens used of one shard of the limit buckets.
func (p *warmPage) collectLimits(page *Warm, shard int) {
	p.e.buckets.each(shard, func(k bucketKey, b *bucket) {
		l := p.limits[k.limit]
		if l == nil || b.last == 0 {
			return
		}
		tokens := min(float64(l.Burst), b.tokens+float64(max(p.now-b.last, 0))/1e9*l.rate)
		if used := float64(l.Burst) - tokens; used >= 0.5 {
			page.Limits = append(page.Limits, WarmLimit{Client: k.key.String(), Limit: l.ID, Used: used})
		}
	})
}

// collectClients adds the scenario state of one shard of the client table.
func (p *warmPage) collectClients(page *Warm, shard int) {
	login := p.cfg.thr[config.ScenarioLoginBruteforce]
	stuffing, probing, crawl, waf := p.size(config.ScenarioCredentialStuffing), p.size(config.ScenarioPathProbing), p.size(config.ScenarioAggressiveCrawl), p.size(config.ScenarioWAFRepeat)
	p.e.clients.each(shard, func(k Key, s *clientState) {
		c := warmClient(k, s, login, p.now, p.sec, stuffing, probing, crawl, waf)
		if c.LoginFast > 0 || c.LoginSlow > 0 || c.Crawl > 0 || c.Users != nil || c.ProbeW > 0 || c.WAF != nil || c.WAFHits > 0 {
			page.Clients = append(page.Clients, c)
		}
	})
}

// warmClient is the warm state of one client: its windows and the registers
// and ids of the sketches whose window is still open.
func warmClient(k Key, s *clientState, login config.Thresholds, now, sec, stuffing, probing, crawl, waf int64) WarmClient {
	c := WarmClient{Client: k.String(),
		LoginFast: s.loginFast.value(now, int64(login.WindowS)*sec), LoginSlow: s.loginSlow.value(now, int64(login.SlowWindowS)*sec),
		Crawl: s.crawl.value(now, crawl)}
	if c.LoginFast > 0 || c.LoginSlow > 0 {
		c.LoginN = s.loginN
	}
	if u := s.users; u != nil && u.start != 0 && now-u.start < stuffing && !u.h.blank() {
		c.Users = u.h.registers()
	}
	if q := s.probe; q != nil && q.start != 0 && now-q.start < probing && q.weight > 0 {
		c.Probe, c.ProbeW = append([]uint32(nil), q.ids...), q.weight
	}
	if w := s.waf; w != nil && w.start != 0 && now-w.start < waf && (len(w.ids) > 0 || w.hits > 0) {
		c.WAF, c.WAFHits = append([]int(nil), w.ids...), w.hits
	}
	return c
}

// collectSites adds the crawl window, baseline and sketches of every site.
func (p *warmPage) collectSites(page *Warm) {
	e := p.e
	e.sitesMu.Lock()
	sites := make(map[string]*siteState, len(e.sites))
	for h, s := range e.sites {
		sites[h] = s
	}
	e.sitesMu.Unlock()
	stuffing := p.size(config.ScenarioCredentialStuffing)
	for h, s := range sites {
		ws := warmSite(h, s, p.now, stuffing)
		if ws.Crawl > 0 || ws.Baseline > 0 || ws.Clients != nil || ws.Users != nil {
			page.Sites = append(page.Sites, ws)
		}
	}
}

// warmSite is the warm state of one website: its window, baseline and the
// registers of its sketches whose window is still open.
func warmSite(h string, s *siteState, now, stuffing int64) WarmSite {
	s.mu.Lock()
	ws := WarmSite{Host: h, Crawl: s.total, Baseline: s.baseline}
	if s.clients != nil && !s.clients.blank() {
		ws.Clients = s.clients.registers()
	}
	if u := &s.users; u.h != nil && u.start != 0 && now-u.start < stuffing && !u.h.blank() {
		ws.Users = u.h.registers()
	}
	s.mu.Unlock()
	return ws
}

// collectRoutes adds the route_wave state of one shard of the route table.
func (p *warmPage) collectRoutes(page *Warm, shard int) {
	rt := p.cfg.dist.thr[config.DetectorRouteWave]
	p.e.d.routes.each(shard, func(k string, s *routeState) {
		host, route, ok := cutKey(k)
		if !ok {
			return
		}
		s.roll(p.now, rt)
		wr := WarmRoute{Host: host, Route: route, Failed: s.failures, Passed: s.successes, New: s.newSenders, Baseline: s.baseline, Windows: s.windows}
		if s.senders != nil && !s.senders.blank() {
			wr.Senders = s.senders.registers()
		}
		if wr.Failed > 0 || wr.Passed > 0 || wr.Windows > 0 || wr.Senders != nil {
			page.Routes = append(page.Routes, wr)
		}
	})
}

// collectAccounts adds the account_wave state of one shard of the account
// table.
func (p *warmPage) collectAccounts(page *Warm, shard int) {
	win := int64(p.cfg.dist.thr[config.DetectorAccountWave].WindowS) * p.sec
	p.e.d.accounts.each(shard, func(user uint64, a *accountState) {
		wa := WarmAccount{User: user}
		if a.start != 0 && p.now-a.start < win {
			wa.Failed = a.failures
			wa.Senders = append([]uint64(nil), a.senders[:min(a.nSenders, len(a.senders))]...)
		}
		if a.flagged > p.now {
			wa.FlaggedMS, wa.Attempts = (a.flagged-p.now)/int64(time.Millisecond), a.attempts
		}
		if wa.Failed > 0 || wa.FlaggedMS > 0 {
			page.Accounts = append(page.Accounts, wa)
		}
	})
}

// collectWaves adds the waves that run now.
func (p *warmPage) collectWaves(page *Warm) {
	e := p.e
	t := e.now()
	e.d.mu.Lock()
	defer e.d.mu.Unlock()
	for key, w := range e.d.byKey {
		if !w.Ended.IsZero() || !t.Before(w.Until) {
			continue
		}
		_, _, noteKey := cutWaveKey(key)
		n := WaveNote{ID: w.ID, Detector: w.Detector, Host: w.Host, Key: noteKey, Route: w.Route, Action: w.Action, Started: w.Started.UnixMilli(), Until: w.Until.UnixMilli(),
			Senders: w.Senders, Count: w.Count, Threshold: w.Threshold, WindowS: w.WindowS, Baseline: w.Baseline, Fingerprint: w.Fingerprint, FPKind: w.FPKind,
			UserAgents: w.UserAgents, RequestSig: w.RequestSig, WAFRules: capInts(w.WAFRules, 32), Incident: w.Incident, Strong: w.strongCluster}
		for fp := range w.clusterFPs {
			n.ClusterFPs = append(n.ClusterFPs, fp)
		}
		page.Waves = append(page.Waves, n)
	}
}

// cutKey splits the key of a route state, "host|route".
func cutKey(k string) (host, route string, ok bool) {
	for i := 0; i < len(k); i++ {
		if k[i] == '|' {
			return k[:i], k[i+1:], true
		}
	}
	return "", "", false
}
