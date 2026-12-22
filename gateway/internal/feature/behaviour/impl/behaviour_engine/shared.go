package behaviour_engine

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
)

// Counting across the nodes of a group (ADR-0010). Behind a balancer a
// client's requests land on every node, so a limit or a scenario that
// counts on one node sees a part of them. There is no shared counter and
// nothing in the request path asks another node: every node counts as on a
// single gateway and, once a second, tells the others what it counted in
// that second (Counts). A node adds what the others tell it to its own
// counters, as if those requests had come to it, without deciding anything:
// the next request of the client that reaches this node meets the sum.
//
// So a limit of n lets a client pass n plus what the nodes take in the
// second a count travels, and a scenario fires on the first node that sees
// a request after the sum is over its threshold. Each node tells only what
// it counted itself, so nothing is added twice.
//
// The sketches of user names and clients are merged by the hashes
// themselves, which is why the nodes of a group hash under one key
// (SetHashKey).

// Counts is what one node counted in about one second.
type Counts struct {
	Limits  []LimitCount  `json:"limits,omitempty"`
	Clients []ClientCount `json:"clients,omitempty"`
	Sites   []SiteCount   `json:"sites,omitempty"`
	// Dist is what the detectors of distributed attacks counted
	// (shared_dist.go).
	Dist *DistCounts `json:"dist,omitempty"`
}

// LimitCount: requests of one client key that matched one rate limit.
type LimitCount struct {
	Client string `json:"client"`
	Limit  string `json:"limit"`
	N      int    `json:"n"`
}

// ProbeCount is one probed path: its hash and its weight.
type ProbeCount struct {
	ID uint32 `json:"id"`
	W  int    `json:"w"`
}

// ClientCount: what the scenarios counted of one client key.
type ClientCount struct {
	Client      string       `json:"client"`
	LoginFailed int          `json:"login_failed,omitempty"`
	Crawl       int          `json:"crawl,omitempty"`
	Users       []uint64     `json:"users,omitempty"`
	Probe       []ProbeCount `json:"probe,omitempty"`
	WAF         []int        `json:"waf,omitempty"`
	WAFHits     int          `json:"waf_hits,omitempty"`
}

// SiteCount: what counts per website, the crawl baseline (requests and the
// clients that made them) and the user names of failed logins.
type SiteCount struct {
	Host    string   `json:"host"`
	Crawl   int      `json:"crawl,omitempty"`
	Clients []uint64 `json:"clients,omitempty"`
	Users   []uint64 `json:"users,omitempty"`
}

// Bounds of what one node tells per second, and of each list in it. What
// is over stays counted on its node only.
const (
	shareEntries = 2000
	shareUsers   = 32
	shareProbes  = probeCapacity
	shareWAF     = wafCapacity
	shareSiteIDs = 512
	shareMaxN    = 1 << 20
)

type limitShare struct {
	key   Key
	limit string
}

type sharer struct {
	mu      sync.Mutex
	limits  map[limitShare]int
	clients map[Key]*ClientCount
	sites   map[string]*SiteCount
	dist    distShare
	// notShared counts what did not fit.
	notShared atomic.Uint64
}

func newSharer() *sharer {
	return &sharer{limits: map[limitShare]int{}, clients: map[Key]*ClientCount{}, sites: map[string]*SiteCount{}}
}

// EnableSharing makes the engine note what it counts, for TakeCounts. A
// single gateway never calls it and notes nothing.
func (e *Engine) EnableSharing() { e.share.Store(newSharer()) }

// NotShared is how many counts did not fit into what this node told.
func (e *Engine) NotShared() uint64 {
	if sh := e.share.Load(); sh != nil {
		return sh.notShared.Load()
	}
	return 0
}

func (sh *sharer) limit(key Key, id string) {
	sh.mu.Lock()
	k := limitShare{key, id}
	if _, ok := sh.limits[k]; ok || len(sh.limits) < shareEntries {
		sh.limits[k]++
	} else {
		sh.notShared.Add(1)
	}
	sh.mu.Unlock()
}

func (sh *sharer) client(key Key, f func(*ClientCount)) {
	sh.mu.Lock()
	c := sh.clients[key]
	if c == nil {
		if len(sh.clients) >= shareEntries {
			sh.mu.Unlock()
			sh.notShared.Add(1)
			return
		}
		c = &ClientCount{}
		sh.clients[key] = c
	}
	f(c)
	sh.mu.Unlock()
}

func (sh *sharer) site(host string, f func(*SiteCount)) {
	sh.mu.Lock()
	s := sh.sites[host]
	if s == nil {
		if len(sh.sites) >= capacitySites {
			sh.mu.Unlock()
			sh.notShared.Add(1)
			return
		}
		s = &SiteCount{Host: host}
		sh.sites[host] = s
	}
	f(s)
	sh.mu.Unlock()
}

// TakeCounts returns what the engine counted since the last call and starts
// anew; nil: nothing.
func (e *Engine) TakeCounts() *Counts {
	sh := e.share.Load()
	if sh == nil {
		return nil
	}
	sh.mu.Lock()
	limits, clients, sites := sh.limits, sh.clients, sh.sites
	if len(limits)+len(clients)+len(sites) == 0 && sh.dist.empty() {
		sh.mu.Unlock()
		return nil
	}
	sh.limits, sh.clients, sh.sites = map[limitShare]int{}, map[Key]*ClientCount{}, map[string]*SiteCount{}
	dist := sh.takeDist()
	sh.mu.Unlock()
	out := &Counts{Dist: dist}
	for k, n := range limits {
		out.Limits = append(out.Limits, LimitCount{Client: k.key.String(), Limit: k.limit, N: n})
	}
	for k, c := range clients {
		c.Client = k.String()
		out.Clients = append(out.Clients, *c)
	}
	for _, s := range sites {
		out.Sites = append(out.Sites, *s)
	}
	return out
}

func sharedKey(s string) (Key, bool) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return Key{}, false
	}
	k, bits := KeyOf(p.Addr())
	return k, k.IsValid() && bits == p.Bits() && k == p
}

func bounded(n int) int { return min(max(n, 0), shareMaxN) }

// ApplyCounts adds what another node counted to this engine's counters. It
// decides nothing and writes no event. What does not parse or names a limit
// this node does not have is left out; lists are cut at their bounds.
func (e *Engine) ApplyCounts(c *Counts) {
	if c == nil {
		return
	}
	cfg := e.cfg.Load()
	e.applyDist(cfg, c.Dist)
	t := e.now()
	now := t.UnixNano()
	boundCounts(c)
	byID := limitsByID(cfg)
	for _, lc := range c.Limits {
		e.applyLimitCount(byID, lc, now)
	}
	for i := range c.Clients {
		e.applyClientCount(cfg, &c.Clients[i], now)
	}
	for i := range c.Sites {
		e.applySiteCount(cfg, &c.Sites[i], now)
	}
}

// boundCounts cuts the lists of what another node tells at the bounds of
// what this node takes in.
func boundCounts(c *Counts) {
	c.Limits = c.Limits[:min(len(c.Limits), shareEntries)]
	c.Clients = c.Clients[:min(len(c.Clients), shareEntries)]
	c.Sites = c.Sites[:min(len(c.Sites), capacitySites)]
}

// limitsByID indexes the limits this node has by their id, for what another
// node tells.
func limitsByID(cfg *compiled) map[string]*Limit {
	byID := make(map[string]*Limit, len(cfg.limits))
	for _, l := range cfg.limits {
		byID[l.ID] = l
	}
	return byID
}

// applyLimitCount adds the tokens another node counted of one client key on
// one limit. What does not parse, names a limit this node does not have, or
// counts nothing is left out.
func (e *Engine) applyLimitCount(byID map[string]*Limit, lc LimitCount, now int64) {
	l := byID[lc.Limit]
	key, ok := sharedKey(lc.Client)
	if !ok || l == nil || lc.N <= 0 {
		return
	}
	n := float64(bounded(lc.N))
	e.buckets.with(bucketKey{key, l.idx}, true, func(b *bucket) {
		if b.last == 0 {
			b.tokens, b.last = float64(l.Burst), now
		}
		b.tokens = min(float64(l.Burst), b.tokens+float64(max(now-b.last, 0))/1e9*l.rate)
		b.last = now
		// Never further below zero than one burst: a node that tells
		// too much cannot lock a client out for long.
		b.tokens = max(b.tokens-n, -float64(l.Burst))
	})
}

// applyClientCount adds what another node counted of one client key: the
// scenarios of failed logins, user names, probed paths, crawl and WAF. What
// does not parse is left out, lists are cut at their bounds and numbers at
// the bounds of the counts.
func (e *Engine) applyClientCount(cfg *compiled, cc *ClientCount, now int64) {
	key, ok := sharedKey(cc.Client)
	if !ok {
		return
	}
	e.clients.with(key, true, func(s *clientState) {
		s.seen = now
		s.addLoginFailures(cfg, cc, now)
		s.addSharedUsers(cfg, cc.Users, now)
		s.addSharedProbes(cfg, cc.Probe, now)
		s.addSharedCrawl(cfg, cc.Crawl, now)
		s.addSharedWAF(cfg, cc.WAF, cc.WAFHits, now)
	})
}

// addLoginFailures adds the failed logins another node counted of the
// client to its fast and slow windows.
func (s *clientState) addLoginFailures(cfg *compiled, cc *ClientCount, now int64) {
	if n := bounded(cc.LoginFailed); n > 0 {
		th := cfg.thr[config.ScenarioLoginBruteforce]
		s.loginFast.add(now, int64(th.WindowS)*int64(time.Second), float32(n))
		s.loginSlow.add(now, int64(th.SlowWindowS)*int64(time.Second), float32(n))
		s.loginN += n
	}
}

// addSharedUsers adds the user names another node saw of the client's failed
// logins to its sketch, within the bound of the counts.
func (s *clientState) addSharedUsers(cfg *compiled, users []uint64, now int64) {
	if len(users) == 0 {
		return
	}
	th := cfg.thr[config.ScenarioCredentialStuffing]
	if s.users == nil {
		s.users = &userSketch{h: newHLL(6)}
	}
	for _, u := range users[:min(len(users), shareUsers)] {
		s.users.add(now, int64(th.WindowS)*int64(time.Second), u)
	}
}

// addSharedProbes adds the probed paths another node saw of the client to
// its sketch, within the bound of the counts and with the weight of a probe
// path kept in between one and probeWeight.
func (s *clientState) addSharedProbes(cfg *compiled, probes []ProbeCount, now int64) {
	if len(probes) == 0 {
		return
	}
	th := cfg.thr[config.ScenarioPathProbing]
	if s.probe == nil {
		s.probe = &distinct[uint32]{}
	}
	for _, p := range probes[:min(len(probes), shareProbes)] {
		s.probe.add(now, int64(th.WindowS)*int64(time.Second), p.ID, min(max(p.W, 1), probeWeight), probeCapacity)
	}
}

// addSharedCrawl adds the crawl requests another node counted of the client
// to its window.
func (s *clientState) addSharedCrawl(cfg *compiled, crawl int, now int64) {
	if n := bounded(crawl); n > 0 {
		s.crawl.add(now, int64(cfg.thr[config.ScenarioAggressiveCrawl].WindowS)*int64(time.Second), float32(n))
	}
}

// addSharedWAF adds the WAF rule ids and hits another node counted of the
// client, the ids within the bound of the counts.
func (s *clientState) addSharedWAF(cfg *compiled, waf []int, hits int, now int64) {
	if len(waf) == 0 {
		return
	}
	th := cfg.thr[config.ScenarioWAFRepeat]
	if s.waf == nil {
		s.waf = &distinct[int]{}
	}
	for _, id := range waf[:min(len(waf), shareWAF)] {
		s.waf.add(now, int64(th.WindowS)*int64(time.Second), id, 1, wafCapacity)
	}
	s.waf.hits += bounded(hits)
}

// applySiteCount adds what another node counted of one website: the crawl
// baseline (requests and the clients that made them) and the user names of
// failed logins. A website this node does not know is left out, lists are
// cut at their bounds.
func (e *Engine) applySiteCount(cfg *compiled, sc *SiteCount, now int64) {
	s := e.site(sc.Host)
	if s == nil {
		return
	}
	s.addSharedCrawl(cfg, sc, now)
	s.addSharedSiteUsers(cfg, sc.Users, now)
}

// addSharedCrawl adds the crawl baseline another node counted of the website:
// n requests of these clients, within the bound of the counts.
func (s *siteState) addSharedCrawl(cfg *compiled, sc *SiteCount, now int64) {
	n := bounded(sc.Crawl)
	if n <= 0 {
		return
	}
	s.addCrawl(now, int64(cfg.thr[config.ScenarioAggressiveCrawl].WindowS)*int64(time.Second), n, sc.Clients[:min(len(sc.Clients), shareSiteIDs)])
}

// addSharedSiteUsers adds the user names of failed logins another node saw
// on the website to its sketch, within the bound of the counts.
func (s *siteState) addSharedSiteUsers(cfg *compiled, users []uint64, now int64) {
	if len(users) == 0 {
		return
	}
	th := cfg.thr[config.ScenarioCredentialStuffing]
	s.mu.Lock()
	for _, u := range users[:min(len(users), shareSiteIDs)] {
		s.users.add(now, int64(th.WindowS)*int64(time.Second), u)
	}
	s.mu.Unlock()
}

// addCrawl is observeCrawl for what another node counted: n requests of
// these clients.
func (s *siteState) addCrawl(now, size int64, n int, clients []uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.start == 0 {
		s.start = now
	}
	s.total += float64(n)
	for _, c := range clients {
		s.clients.add(c)
	}
}

// noteShared notes what Observe counts of one request, for the other nodes.
func (e *Engine) noteShared(sh *sharer, r *Request, o Outcome, key Key, h string, site, loginFailed, probing, crawl, waf bool) {
	sh.client(key, func(c *ClientCount) {
		if loginFailed {
			c.LoginFailed++
			if o.HasUser && len(c.Users) < shareUsers {
				c.Users = append(c.Users, o.UserHash)
			}
		}
		if probing && len(c.Probe) < shareProbes {
			w := 1
			if isProbePath(r.Path) {
				w = probeWeight
			}
			c.Probe = append(c.Probe, ProbeCount{ID: uint32(hashString(r.Path)), W: w})
		}
		if crawl {
			c.Crawl++
		}
		if waf {
			c.WAFHits++
			for _, id := range o.WAFRules {
				if len(c.WAF) < shareWAF {
					c.WAF = append(c.WAF, id)
				}
			}
		}
	})
	if !site || !(crawl || (loginFailed && o.HasUser)) {
		return
	}
	sh.site(h, func(s *SiteCount) {
		if crawl {
			s.Crawl++
			if len(s.Clients) < shareSiteIDs {
				s.Clients = append(s.Clients, hashKey(key))
			}
		}
		if loginFailed && o.HasUser && len(s.Users) < shareSiteIDs {
			s.Users = append(s.Users, o.UserHash)
		}
	})
}
