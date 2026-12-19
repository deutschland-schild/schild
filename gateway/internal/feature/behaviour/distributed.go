package behaviour

// FEAT-06: distributed attacks through residential proxies. Senders rotate
// IP and user agent, so per-sender counters (FEAT-05) never fill up. These
// detectors count by target (route, account), by request shape and by
// client fingerprint, and respond per route or per account, time-boxed,
// never by address. Everything is in memory and bounded; wave events carry
// no address, user name or account key. This file holds configuration, state
// and enforcement; the wave lifecycle and the per-detector observers live in
// distributed_waves.go.

import (
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
)

// Capacities of the distributed tables.
const (
	CapacityRoutes      = 1024
	CapacityAccounts    = 65536
	CapacityFPs         = 16384
	CapacityShapes      = 16384
	CapacityWaves       = 256
	bloomBits           = 1 << 20
	minRouteWaveSenders = 3
)

// DistributedDefaults per detector (conservative; open question of the spec:
// tune in the testlab).
var DistributedDefaults = map[string]config.DetectorThresholds{
	config.DetectorRouteWave:          {Count: 30, WindowS: 60, Factor: 5},
	config.DetectorAccountWave:        {Count: 10, WindowS: 600},
	config.DetectorShapeWave:          {Count: 20, WindowS: 60},
	config.DetectorFingerprintCluster: {Count: 20, WindowS: 300},
	config.DetectorInconsistency:      {Count: 20, WindowS: 300},
}

// Responses.
const (
	RespRouteTighten    = "route_tighten"
	RespAccountSlowdown = "account_slowdown"
	RespShapeBlock      = "shape_block"

	ReasonLearning       = "learning"
	ReasonGatewayObserve = "gateway_observe"

	// AccountWaitCap is the hard cap of account_slowdown: never a lockout.
	AccountWaitCap = 5 * time.Minute
)

var detectorResponse = map[string]string{
	config.DetectorRouteWave: RespRouteTighten, config.DetectorFingerprintCluster: RespRouteTighten, config.DetectorInconsistency: RespRouteTighten,
	config.DetectorAccountWave: RespAccountSlowdown, config.DetectorShapeWave: RespShapeBlock,
}

type distCompiled struct {
	mode       map[string]string
	thr        map[string]config.DetectorThresholds
	routes     []*regexp.Regexp
	routeSrc   []string
	tighten    config.RouteTighten
	slowdown   config.AccountSlowdown
	learnUntil time.Time
	ja4Header  string
}

func compileDistributed(d config.Distributed, installed time.Time) *distCompiled {
	c := &distCompiled{mode: map[string]string{}, thr: map[string]config.DetectorThresholds{}, tighten: d.Responses.RouteTighten, slowdown: d.Responses.AccountSlowdown,
		ja4Header: d.Fingerprint.JA4Header}
	for _, id := range config.DetectorIDs {
		det := d.Detectors.Get(id)
		c.mode[id] = det.Mode
		if c.mode[id] == "" {
			c.mode[id] = config.DistributedObserve
		}
		t := DistributedDefaults[id]
		if det.Thresholds.Count > 0 {
			t.Count = det.Thresholds.Count
		}
		if det.Thresholds.WindowS > 0 {
			t.WindowS = det.Thresholds.WindowS
		}
		if det.Thresholds.Factor > 0 {
			t.Factor = det.Thresholds.Factor
		}
		c.thr[id] = t
	}
	for _, r := range d.Routes {
		c.routes = append(c.routes, routeRe(r))
		c.routeSrc = append(c.routeSrc, r)
	}
	if c.tighten.Minutes <= 0 {
		c.tighten.Minutes = 20
	}
	if c.tighten.MaxMinutes <= 0 {
		c.tighten.MaxMinutes = 120
	}
	if c.tighten.LimitPerMinute <= 0 {
		c.tighten.LimitPerMinute = 10
	}
	if c.slowdown.StartS <= 0 {
		c.slowdown.StartS = 5
	}
	if c.slowdown.MaxS <= 0 {
		c.slowdown.MaxS = 60
	}
	days := d.LearningDays
	if days < 14 {
		days = 14
	}
	if !installed.IsZero() {
		c.learnUntil = installed.Add(time.Duration(days) * 24 * time.Hour)
	} else {
		c.learnUntil = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC) // unknown install date: keep learning
	}
	return c
}

// ---------------------------------------------------------------- state

type routeState struct {
	start      int64
	failures   float64
	successes  float64
	senders    *hll
	newSenders float64
	baseline   float64
	windows    int
	incStart   int64
	incFails   int
	incAll     int
	lastSeen   int64
}

type accountState struct {
	start    int64
	failures int
	senders  [4]uint64
	nSenders int
	flagged  int64 // until (unix nanos) the account counts as attacked
	attempts int   // failed attempts while flagged
	next     int64 // next allowed attempt without a session cookie
	lastSeen int64
}

type fpState struct {
	start    int64
	senders  *hll
	uas      []uint32
	lastSeen int64
}

type shapeState struct {
	start    int64
	senders  *hll
	lastSeen int64
}

// Wave is one detected distributed attack.
type Wave struct {
	ID, Detector, Host, Route, Response string
	Mode, Action, Reason                string
	Started, Until, Ended               time.Time
	EndReason                           string
	Senders, Count, Threshold, WindowS  int
	Baseline                            float64
	Fingerprint, FPKind                 string
	UserAgents                          int
	RequestSig                          string
	WAFRules                            []int
	Stopped                             int
	Incident                            string
	clusterFPs                          map[string]bool
	strongCluster                       bool
	// foreign: another node of the group detected the wave and wrote its
	// event; this node holds it (shared_dist.go).
	foreign bool
	tokens  float64
	last    int64
}

// Active reports whether the response is enforced at t.
func (w *Wave) Active(t time.Time) bool {
	return w.Action == config.DistributedRespond && w.Ended.IsZero() && t.Before(w.Until)
}

type dist struct {
	routes   *table[string, routeState]
	accounts *table[uint64, accountState]
	fps      *table[string, fpState]
	shapes   *table[string, shapeState]
	bloomMu  sync.Mutex
	bloom    [2][]uint64
	bloomAt  int64

	mu      sync.Mutex
	waves   map[string]*Wave // by id, at most CapacityWaves
	byKey   map[string]*Wave // detector|host|route (or sig), running or cooling down
	cookies map[string]map[string]bool
}

func newDist() *dist {
	return &dist{
		routes:   newTable[string, routeState](CapacityRoutes, func(k string) uint64 { return hashString(k) }),
		accounts: newTable[uint64, accountState](CapacityAccounts, func(k uint64) uint64 { return k }),
		fps:      newTable[string, fpState](CapacityFPs, func(k string) uint64 { return hashString(k) }),
		shapes:   newTable[string, shapeState](CapacityShapes, func(k string) uint64 { return hashString(k) }),
		bloom:    [2][]uint64{make([]uint64, bloomBits/64), make([]uint64, bloomBits/64)},
		waves:    map[string]*Wave{},
		byKey:    map[string]*Wave{},
		cookies:  map[string]map[string]bool{},
	}
}

// seenBefore reports whether this sender was seen on this route before
// (two generations of a bloom filter, rotated daily) and records it.
func (d *dist) seenBefore(x uint64, now int64) bool {
	d.bloomMu.Lock()
	defer d.bloomMu.Unlock()
	if d.bloomAt == 0 {
		d.bloomAt = now
	}
	if now-d.bloomAt > int64(24*time.Hour) {
		d.bloom[1], d.bloom[0] = d.bloom[0], d.bloom[1]
		clear(d.bloom[0])
		d.bloomAt = now
	}
	seen := true
	for i := uint64(0); i < 3; i++ {
		h := (x ^ (i * 0x9e3779b97f4a7c15)) * 0xbf58476d1ce4e5b9
		bit := (h >> 7) % bloomBits
		w, m := bit/64, uint64(1)<<(bit%64)
		if d.bloom[0][w]&m == 0 && d.bloom[1][w]&m == 0 {
			seen = false
		}
		d.bloom[0][w] |= m
	}
	return seen
}

// LearnCookies records the names of cookies the app set on a site. A
// request that sends one of them back carries a session cookie.
func (e *Engine) LearnCookies(hostHeader string, names []string) {
	if len(names) == 0 {
		return
	}
	h := host(hostHeader)
	if e.KnownHost != nil && !e.KnownHost(h) {
		return
	}
	d := e.d
	d.mu.Lock()
	defer d.mu.Unlock()
	m := d.cookies[h]
	if m == nil {
		if len(d.cookies) >= CapacitySites {
			for k := range d.cookies {
				delete(d.cookies, k)
				break
			}
		}
		m = map[string]bool{}
		d.cookies[h] = m
	}
	for _, n := range names {
		if len(m) < 64 && n != "" && len(n) <= 128 {
			m[n] = true
		}
	}
}

// HasSession reports whether a request sends back a cookie the app set.
func (e *Engine) HasSession(r *Request) bool {
	if len(r.CookieNames) == 0 {
		return false
	}
	h := host(r.Host)
	e.d.mu.Lock()
	defer e.d.mu.Unlock()
	m := e.d.cookies[h]
	for _, n := range r.CookieNames {
		if m[n] {
			return true
		}
	}
	return false
}

// routeKey returns the distributed route of a request (login route of an
// enabled preset or an operator-marked route) or "".
func (e *Engine) routeKey(c *compiled, r *Request) (string, bool) {
	p := r.Path
	canon := canonPath(p)
	for i := range loginRoutes {
		lr := &loginRoutes[i]
		if c.presets[lr.Preset] && routeIs(lr.Path, p, canon) {
			return lr.Path, true
		}
	}
	for i, re := range c.dist.routes {
		if re.MatchString(p) || canon != "" && re.MatchString(canon) {
			return c.dist.routeSrc[i], false
		}
	}
	return "", false
}

func waveKey(detector, host, route string) string { return detector + "|" + host + "|" + route }

// cutWaveKey is the reverse of waveKey (a host holds no "|").
func cutWaveKey(k string) (detector, host, route string) {
	detector, rest, _ := strings.Cut(k, "|")
	host, route, _ = strings.Cut(rest, "|")
	return detector, host, route
}

// ---------------------------------------------------------------- enforce

// checkDistributed runs in Check for unsafe methods on a tightened route.
func (e *Engine) checkDistributed(c *compiled, r *Request) Verdict {
	if r.Method == "GET" || r.Method == "HEAD" || r.Method == "OPTIONS" {
		return Verdict{} // the login form itself stays reachable
	}
	route, _ := e.routeKey(c, r)
	if route == "" {
		return Verdict{}
	}
	h := host(r.Host)
	now := r.Time
	session := e.HasSession(r)
	d := e.d
	d.mu.Lock()
	defer d.mu.Unlock()
	var v Verdict
	for _, det := range []string{config.DetectorRouteWave, config.DetectorFingerprintCluster, config.DetectorInconsistency} {
		w := d.byKey[waveKey(det, h, route)]
		if w == nil || !w.Active(now) {
			continue
		}
		// Who is limited: requests without a session cookie the app set, and
		// requests of the cluster when the fingerprint is strong (JA4). A
		// header-set fingerprint is shared by many ordinary browsers, so it
		// never overrides a session cookie.
		inCluster := r.StrongFP && w.clusterFPs[r.Fingerprint]
		if session && !inCluster {
			continue
		}
		rate := float64(c.dist.tighten.LimitPerMinute) / 60
		burst := float64(c.dist.tighten.LimitPerMinute)
		t := now.UnixNano()
		if w.last == 0 {
			w.tokens, w.last = burst, t
		}
		w.tokens = min(burst, w.tokens+float64(max(t-w.last, 0))/1e9*rate) // a clock stepping back adds nothing
		w.last = t
		if w.tokens >= 1 {
			w.tokens--
			return Verdict{}
		}
		w.Stopped++
		retry := time.Duration((1 - w.tokens) / rate * 1e9)
		v = Verdict{RateLimited: true, LimitID: "distributed", WaveID: w.ID, RetryAfter: retry}
		return v
	}
	return v
}

// AccountWait is checked after the gate read the login user name: an
// attacked account answers attempts without a session cookie with 429
// until the growing wait has passed (at most AccountWaitCap). Attempts with
// a session cookie always pass, so nobody can lock the real user out.
func (e *Engine) AccountWait(r *Request, userHash uint64) Verdict {
	c := e.cfg.Load()
	if c.dist.mode[config.DetectorAccountWave] != config.DistributedRespond || e.distAction(c, r.Time) != config.DistributedRespond {
		return Verdict{}
	}
	if e.HasSession(r) {
		return Verdict{}
	}
	now := r.Time.UnixNano()
	var wait time.Duration
	e.d.accounts.with(userHash, false, func(a *accountState) {
		if a == nil || a.flagged <= now || a.next <= now {
			return
		}
		wait = min(time.Duration(a.next-now), AccountWaitCap)
	})
	if wait <= 0 {
		return Verdict{}
	}
	route, _ := e.routeKey(c, r)
	e.d.mu.Lock()
	if w := e.d.byKey[waveKey(config.DetectorAccountWave, host(r.Host), route)]; w != nil {
		w.Stopped++
	}
	e.d.mu.Unlock()
	return Verdict{RateLimited: true, LimitID: "distributed", RetryAfter: wait}
}

// ShapeBlocked reports a running shape_block for a request shape.
func (e *Engine) ShapeBlocked(sig string, t time.Time) (incident string, ok bool) {
	if sig == "" {
		return "", false
	}
	e.d.mu.Lock()
	defer e.d.mu.Unlock()
	w := e.d.byKey[waveKey(config.DetectorShapeWave, "", sig)]
	if w == nil || !w.Active(t) {
		return "", false
	}
	w.Stopped++
	return w.Incident, true
}

// Learning reports whether t is inside the learning period of a fresh
// installation (at least learning_days from the first start; an unknown
// first start keeps learning). Scenarios and distributed detectors act only
// after it.
func (c *compiled) Learning(t time.Time) bool { return t.Before(c.dist.learnUntil) }

// distAction is respond only after the learning period and never while the
// gateway observes.
func (e *Engine) distAction(c *compiled, t time.Time) string {
	if c.observe || t.Before(c.dist.learnUntil) {
		return config.DistributedObserve
	}
	return config.DistributedRespond
}

func (e *Engine) distReason(c *compiled, t time.Time) string {
	switch {
	case c.observe:
		return ReasonGatewayObserve
	case t.Before(c.dist.learnUntil):
		return ReasonLearning
	}
	return ""
}

// observeDistributed feeds one finished request into the distributed
// detectors: shape_wave by request shape (also without an app answer), then
// the route, fingerprint and account detectors on what the app answered.
func (e *Engine) observeDistributed(c *compiled, r *Request, o Outcome, key Key) {
	now := r.Time.UnixNano()
	h := host(r.Host)
	if o.Forwarded {
		e.LearnCookies(r.Host, o.Response.CookieNames)
	}
	sender := hashKey(key)
	// sh: in a group, what the detectors count is noted for the other nodes.
	sh := e.share.Load()
	e.observeShape(c, r, o, sender, now, sh)
	if !o.Forwarded {
		return
	}
	route, isLogin := e.routeKey(c, r)
	if route == "" || r.Method == "GET" || r.Method == "HEAD" {
		return
	}
	var failed bool
	if isLogin {
		lr := loginOf(c, r)
		if lr == nil {
			return
		}
		failed = lr.Failed(o.Response)
	} else {
		failed = loginFailedGeneric(o.Response) || statusIn(o.Response.Status, 400, 404)
	}
	rk := h + "|" + route
	first := !e.d.seenBefore(hashString(rk)^sender, now)
	e.observeRoute(c, r, o, route, rk, sender, failed, first, now, sh)
	if !failed {
		if o.HasUser && e.HasSession(r) {
			e.d.accounts.delete(o.UserHash) // success with a session cookie resets the account
		}
		return
	}
	// fingerprint_cluster: one client stack, many senders, rotating agents.
	e.observeFingerprint(c, r, route, rk, sender, now, sh)
	// account_wave: one account, many senders.
	e.observeAccount(c, r, o, route, sender, now, sh)
}

type trigger2 struct {
	count, threshold, window, senders int
	baseline                          float64
	fp, fpKind                        string
	strong                            bool
	uas                               int
	sig                               string
	rules                             []int
	route                             string
}
