// Package behaviour is the engine of the module schild.behaviour: fixed
// scenarios over several requests of a client, rate limits per route (FEAT-05)
// and detectors of attacks from many addresses (FEAT-06).
//
// It is asked for every request, so all of it is in memory and it knows neither
// HTTP nor schild.db: the package requests hands it what it judges by, and
// the package impl stores and shares what must outlive it. An Engine is the
// settings of one config on an EngineState, which a reload hands on; during a
// reload two engines work on one state.
//
// Guarantees:
//   - Every table has a fixed capacity with eviction, so a flood of distinct
//     addresses cannot grow it (see Capacity*).
//   - No request body is stored. Login failures are read from the status
//     code, redirect target and cookie names of the app's answer; a user
//     name is only hashed (keyed per process, or per group in a cluster).
//     The hash goes into a HyperLogLog sketch, and 16 of its bits are kept
//     in memory for one window to count the first names exactly
//     (userSketch). The name is never kept.
//   - net_class cgnat, mobile and tor are never blocked,
//     allowlisted and released senders never; every block expires, the
//     longest after 24 h, or 7 days for data-centre addresses (net_class
//     hosting) that come back (FEAT-05 amendment). Blocks over 24 h are handed
//     to Sink.Persist so a restart does not end them early.
//
// Default thresholds are adapted from CrowdSec hub scenarios (MIT,
// Copyright (c) 2025 CrowdSecurity; see client/NOTICE).
package behaviour

import (
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Capacities of the in-memory tables (entries). With every sub-state in use
// a client entry is below 400 bytes, so the client table stays below ~26 MB
// and the whole package well below 40 MB, whatever the traffic.
const (
	CapacityClients = 65536
	CapacityBuckets = 65536
	CapacityBlocks  = 16384
	CapacitySites   = 256
	CapacityRelease = 4096
)

// Defaults per scenario. login_bruteforce follows the spec (5 failures in
// 1 min or 30 in 1 h; CrowdSec http-bf-wordpress_bf: capacity 5, leak 10 s);
// path_probing 20 distinct 404/403 paths in 1 min (CrowdSec http-probing:
// distinct paths, capacity 10, leak 10 s, statuses 404/403/400, no static
// files); aggressive_crawl 120 non-static GET/HEAD in 1 min, i.e. 2 per
// second (CrowdSec http-crawl-non_statics: capacity 40, leak 0.5 s) and 10
// times the site's own per-client baseline; waf_repeat 2 distinct rules in
// 1 min (FEAT-10); credential_stuffing 10 distinct user names in 10 min.
var Defaults = map[string]config.Thresholds{
	config.ScenarioLoginBruteforce:    {Count: 5, WindowS: 60, SlowCount: 30, SlowWindowS: 3600},
	config.ScenarioCredentialStuffing: {Count: 10, WindowS: 600},
	config.ScenarioPathProbing:        {Count: 20, WindowS: 60},
	config.ScenarioAggressiveCrawl:    {Count: 120, WindowS: 60, BaselineFactor: 10},
	config.ScenarioWAFRepeat:          {Count: 2, WindowS: 60},
}

// SiteStuffingFactor: credential stuffing across the whole site triggers at
// this multiple of the per-client threshold of distinct user names.
const SiteStuffingFactor = 5

// BlockDuration is the block of a ladder level (1-based) for a net class.
func BlockDuration(netClass string, level int) time.Duration {
	return time.Duration(events.BlockDurationS(netClass, level)) * time.Second
}

// BlockCap is the longest block of every net class but hosting;
// HostingBlockCap the longest block of a data-centre address; MaxBlock the
// longest block at all (every block expires by itself).
const (
	BlockCap        = time.Duration(events.MaxBlockDefaultS) * time.Second
	HostingBlockCap = time.Duration(events.MaxBlockHostingS) * time.Second
	MaxBlock        = HostingBlockCap
	// PersistOver: longer blocks are handed to Sink.Persist (schild.db).
	PersistOver = time.Duration(events.PersistOverS) * time.Second
)

// Cooldown between two hits of one scenario for one client key (CrowdSec
// "blackhole" 5 min): further events only count.
const Cooldown = 5 * time.Minute

// repeatMemory: a new block within this time after the last one ends
// climbs one step of the ladder.
const repeatMemory = 24 * time.Hour

// Actions and reasons (events.schema.json).
const (
	ActionObserve = "observe"
	ActionBlock   = "block"

	ReasonNetClass      = "net_class"
	ReasonAllowlisted   = "allowlisted"
	ReasonReleased      = "released"
	ReasonUnverifiedBot = "unverified_bot"
	ReasonSiteScope     = "site_scope"
)

// SharedNetClass reports whether many people share one address (concept 18
// G1): cgnat, mobile and tor exits (tor decided by the initiator 2026-10-28).
// Such addresses are never blocked by behaviour or limits.
func SharedNetClass(nc string) bool { return nc == "cgnat" || nc == "mobile" || nc == "tor" }

// Decide is the action ladder of one hit (pure function).
//
//	mode:   configured mode (observe | block)
//	exempt: "" or ReasonAllowlisted / ReasonReleased / ReasonUnverifiedBot
//
// It returns the action taken, the action mode block would take for this
// client ("hätte gesperrt"), and why the action stayed below the mode.
func Decide(mode, netClass, exempt string) (action, would, reason string) {
	would = ActionBlock
	if SharedNetClass(netClass) || exempt != "" {
		would = ActionObserve
	}
	if mode == ActionBlock {
		switch {
		case exempt != "":
			return ActionObserve, would, exempt
		case SharedNetClass(netClass):
			return ActionObserve, would, ReasonNetClass
		}
		return ActionBlock, would, ""
	}
	return ActionObserve, would, exempt
}

// Request is what the gate knows about a request before it is forwarded.
type Request struct {
	Time        time.Time
	Client      events.Client // full IP and geo (local only)
	IP          netip.Addr
	Allowlisted bool
	// WebsiteAllowlisted marks an address matched by a website-scoped own IP
	// (contracts/website-scope.md). It exempts from automatic blocks, rate
	// limits, and website blocks, but operator/agent manual blocks still take
	// precedence over it.
	WebsiteAllowlisted bool
	// TrustedProxy marks a client address that is itself a configured trusted
	// proxy (e.g. after attribution fell back to the TCP peer): never blocked
	// or rate-limited, so a malformed forwarding header cannot lock out every
	// visitor behind the proxy.
	TrustedProxy bool
	// BotImpersonator reports that bot verification proved the client's IP
	// does not belong to the bot named in User-Agent (bots.VerMismatch).
	BotImpersonator bool
	Method          string
	Host            string
	Path            string
	RawQuery        string
	UserAgent       string
	// FEAT-06: client stack fingerprint (local id), whether it is a strong
	// one (JA4 from a trusted terminator), stage-0 inconsistency and the
	// names (never values) of the cookies the request sends.
	Fingerprint  string
	FPKind       string
	StrongFP     bool
	Inconsistent bool
	CookieNames  []string
	// Released are the clients the operator excepted from a source
	// ("behaviour", "behaviour:<scenario>", "ratelimit", "ratelimit:<id>").
	Released modules.ReleasedClients
	// Received is Time before the request; Time moves to its end for Observe. A
	// release counts from here. Zero: Time.
	Received time.Time

	// login is the login route of the request as ResolveLogin found it with
	// the body at hand; resolved tells that it ran.
	login    *loginRoute
	resolved bool
}

func (r *Request) except(src string) bool {
	if r.Released == nil {
		return false
	}
	at := r.Received
	if at.IsZero() {
		at = r.Time
	}
	return r.Released.Has(r.IP, src, at)
}

// Outcome is what happened after the request.
type Outcome struct {
	Forwarded bool // the app answered (not stopped by schild)
	Response  Response
	// UserHash is the keyed hash of the login user name (HasUser), taken
	// from the body by the gate; the name itself is never kept.
	UserHash uint64
	HasUser  bool
	// WAFRules are the distinct rule ids that matched with blocking intent
	// (CRS with points, local rules, CrowdSec Hub rules that blocked).
	WAFRules []int
	// Shape is the request_sig of a request with blocking-intent WAF
	// matches and ShapeRules its rules (FEAT-06 shape_wave).
	Shape      string
	ShapeRules []int
}

// RateLimitHit is a request over a rate limit, or over a limit a wave put on its
// route. The zero value is none.
type RateLimitHit struct {
	LimitID    string
	RetryAfter time.Duration
	// WaveID names the wave (FEAT-06) whose route_tighten answered.
	WaveID string
	// Observed: the limit was exceeded but not enforced (mode observe, gateway
	// observe, learning or an exemption). It is not named then; the request goes
	// on and counts as would_rate_limit (FEAT-11).
	Observed bool
}

// Stops reports whether the request is answered with 429.
func (h RateLimitHit) Stops() bool { return h.LimitID != "" }

// Incident is what a block tells the store of the request that caused it.
type Incident struct {
	Incident, EventID string
	Time              time.Time
	IP, Host          string
	Reason            string
	Source            string
}

// Sink receives local events and incidents (never blocking).
type Sink struct {
	Emit     func(id, typ string, t time.Time, data any, idx eventlog.Index)
	Incident func(Incident)
	// Persist keeps a block over PersistOver (schild.db, FEAT-05 amendment);
	// Unpersist removes the kept block of a client key (released, deleted
	// under Art. 17, allowlisted). Both must not block the caller.
	Persist   func(events.ActiveBlock)
	Unpersist func(clientKey string)
	// PersistTaken is Persist for a block this node took from its group
	// (blockState.taken), so the mark holds over a restart; nil: Persist.
	PersistTaken func(events.ActiveBlock)
	// Ended reports the incident of a block the operator ended early
	// (Release, DropBlocks: dashboard release, allowlist, schild allow), so
	// the incident is stored as unblocked (FEAT-04 fix round 2: released
	// behaviour incidents still said "Gesperrt"). Must not block.
	Ended func(incident string, at time.Time)
}

// Config is the effective behaviour configuration.
type Config struct {
	Behaviour config.Behaviour
	// Dashboard lists the ids of rate limits created in the dashboard.
	Dashboard map[string]bool
	// GatewayObserve: the gateway runs in mode observe (stage 3, test
	// profile). Then nothing is blocked or limited; scenarios and limits
	// only count what they would have done.
	GatewayObserve bool
	// InstalledAt is the first start of the data directory (FEAT-06
	// learning period); zero means unknown and keeps learning.
	InstalledAt time.Time
}

type compiled struct {
	mode    map[string]string
	thr     map[string]config.Thresholds
	presets map[string]bool
	limits  []*Limit
	observe bool // gateway mode observe: act on nothing
	dist    *distCompiled
}

// Engine applies the settings of one config to what was counted. Safe for
// concurrent use. During a reload two engines work on one EngineState: a client
// that is one failed login short of a block with the old one is so with the new
// one.
type Engine struct {
	*EngineState
	cfg atomic.Pointer[compiled]
}

// EngineState is all that is counted and all that runs: no part of it is a
// setting. It outlives a reload.
type EngineState struct {
	Sink Sink
	Now  func() time.Time
	// KnownHost, when set, restricts per-site state (crawl baselines, site
	// credential-stuffing sketches, learned session cookies) to configured
	// website hosts so arbitrary Host headers cannot evict real sites.
	KnownHost func(host string) bool

	clients  *table[Key, clientState]
	buckets  *table[bucketKey, bucket]
	blocks   *table[Key, blockState]
	released *table[Key, int64]
	long     longBlocks
	sitesMu  sync.Mutex
	sites    map[string]*siteState
	stats    *statsRing
	d        *dist
	// share notes what the engine counts for the other nodes of a group
	// (shared.go); nil on a single gateway.
	share atomic.Pointer[sharer]
	// draw and known: see NewIncident (groupblocks.go).
	draw  atomic.Pointer[func() string]
	known atomic.Pointer[func(incident string) bool]
}

// New returns an engine with cfg that has counted nothing.
func New(cfg Config) *Engine { return NewEngine(NewEngineState(), cfg) }

// NewEngine returns an engine with cfg that goes on with what st has.
func NewEngine(st *EngineState, cfg Config) *Engine {
	e := &Engine{EngineState: st}
	e.SetConfig(cfg)
	return e
}

// NewEngineState returns empty tables.
func NewEngineState() *EngineState {
	e := &EngineState{Now: time.Now,
		clients:  newTable[Key, clientState](CapacityClients, hashKey),
		buckets:  newTable[bucketKey, bucket](CapacityBuckets, func(k bucketKey) uint64 { return hashKey(k.key) ^ uint64(k.limit)*0x9e3779b97f4a7c15 }),
		blocks:   newTable[Key, blockState](CapacityBlocks, hashKey),
		released: newTable[Key, int64](CapacityRelease, hashKey),
		sites:    map[string]*siteState{},
		stats:    newStatsRing(),
		d:        newDist(),
	}
	// ADR-0011: a full block table evicts ended blocks (kept for the escalation
	// memory) before running ones.
	e.blocks.evictFirst = func() func(*blockState) bool {
		now := e.now().UnixNano()
		return func(b *blockState) bool { return b.until <= now }
	}
	return e
}

// SetConfig swaps the configuration (counters are kept).
func (e *Engine) SetConfig(cfg Config) {
	b := cfg.Behaviour
	c := &compiled{mode: map[string]string{}, thr: map[string]config.Thresholds{}, presets: map[string]bool{}, observe: cfg.GatewayObserve,
		dist: compileDistributed(b.Distributed, cfg.InstalledAt)}
	for _, id := range config.ScenarioIDs {
		s := b.Scenarios.Get(id)
		c.mode[id] = s.Mode
		if c.mode[id] == "" {
			c.mode[id] = config.BehaviourObserve
		}
		c.thr[id] = Effective(id, s.Thresholds)
	}
	presets := b.Presets
	if len(presets) == 0 {
		presets = config.BehaviourPresets
	}
	for _, p := range presets {
		c.presets[p] = true
	}
	add := func(l *Limit) {
		if compileLimit(l) != nil || len(c.limits) >= 1<<16-1 {
			return
		}
		l.idx = uint16(len(c.limits))
		c.limits = append(c.limits, l)
	}
	for _, p := range PresetLimits(presets) {
		l := &Limit{RateLimit: p.RateLimit, Source: "preset", Preset: p.Preset, Query: p.Query, Recommended: p.Recommended}
		// FEAT-05: its own entry, else the one mode for all, else its recommendation.
		l.Mode = p.Recommended
		if b.PresetLimits != "" {
			l.Mode = b.PresetLimits
		}
		if m := b.PresetLimitModes[p.ID]; m != "" {
			l.Mode = m
		}
		add(l)
	}
	for _, r := range b.RateLimits {
		src := "config"
		if cfg.Dashboard[r.ID] {
			src = "dashboard"
		}
		add(&Limit{RateLimit: r, Source: src})
	}
	e.cfg.Store(c)
}

// Effective returns the thresholds of a scenario with defaults filled in.
func Effective(id string, t config.Thresholds) config.Thresholds {
	d := Defaults[id]
	if t.Count > 0 {
		d.Count = t.Count
	}
	if t.WindowS > 0 {
		d.WindowS = t.WindowS
	}
	if t.SlowCount > 0 {
		d.SlowCount = t.SlowCount
	}
	if t.SlowWindowS > 0 {
		d.SlowWindowS = t.SlowWindowS
	}
	if t.BaselineFactor > 0 {
		d.BaselineFactor = t.BaselineFactor
	}
	return d
}

// Limits returns the compiled rate limits (presets first).
func (e *Engine) Limits() []*Limit { return e.cfg.Load().limits }

// Mode returns the configured mode of a scenario.
func (e *Engine) Mode(id string) string { return e.cfg.Load().mode[id] }

// EffectiveMode is the mode that acts: observe while the gateway observes.
func (e *Engine) EffectiveMode(id string) string {
	c := e.cfg.Load()
	return c.effective(c.mode[id])
}

// GatewayObserve reports whether the gateway mode caps everything to observe.
func (e *Engine) GatewayObserve() bool { return e.cfg.Load().observe }

func (c *compiled) effective(mode string) string {
	if mode == config.BehaviourOff {
		return mode
	}
	if c.observe {
		return config.BehaviourObserve
	}
	return mode
}

// Thresholds returns the effective thresholds of a scenario.
func (e *Engine) Thresholds(id string) config.Thresholds { return e.cfg.Load().thr[id] }

// ResolveLogin decides, once the body is buffered, whether r is a login
// attempt of an enabled preset, and keeps the answer on r for Observe. form
// is called at most once, and only for a route whose meaning hangs on a
// body field (wp-login.php). It returns the body fields that carry the user
// name, for the gate to hash it (nil for no login attempt and with
// credential_stuffing off).
func (e *Engine) ResolveLogin(r *Request, form func() Form) []string {
	c := e.cfg.Load()
	r.login, r.resolved = matchLogin(c.presets, r.Method, r.Path, r.RawQuery, form), true
	if r.login == nil || c.mode[config.ScenarioCredentialStuffing] == config.BehaviourOff {
		return nil
	}
	return r.login.UserFields
}

// loginOf is the login route of r: what ResolveLogin found, else what the
// request line alone says (a body nobody read counts as unclear).
func loginOf(c *compiled, r *Request) *loginRoute {
	if r.resolved {
		return r.login
	}
	return matchLogin(c.presets, r.Method, r.Path, r.RawQuery, nil)
}

// HashUser turns a user name into the value fed into the sketches. The
// name is normalised and hashed with a per-process random key; the caller
// drops the name right away.
func HashUser(name string) uint64 { return hashString(strings.ToLower(strings.TrimSpace(name))) }

func (e *EngineState) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func host(h string) string {
	h = strings.ToLower(h)
	if i := strings.LastIndexByte(h, ':'); i > 0 && !strings.HasSuffix(h, "]") {
		h = h[:i]
	}
	return strings.Trim(h, "[]")
}
