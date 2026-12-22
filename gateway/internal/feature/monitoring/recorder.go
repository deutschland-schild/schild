package monitoring

import (
	"hash/maphash"
	"math"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"

	"golang.org/x/net/publicsuffix"

	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/pathtpl"
)

// Class is what schild did with a request (disjoint, spec FEAT-11 counting).
type Class uint8

const (
	Forwarded Class = iota
	BlockedWAF
	BlockedBehaviour
	RateLimited
	RejectedLimit
	Challenged
	FailTimeout
	FailBusy
	FailNotReady
	FailPanic
	FailBodyBusy // ADR-0003: refused by the body limits with a 503
	// BlockedCrawler (FEAT-07): 403 from the crawler policy of the website.
	BlockedCrawler
)

// Req is one finished request as the gate saw it. The gate fills it on its
// stack and passes a pointer; Record keeps no reference to it.
type Req struct {
	R          *http.Request
	Class      Class
	WouldBlock bool // forwarded, a stricter mode would have blocked it (WAF)
	WouldRL    bool // forwarded, an enforced rate limit would have answered 429
	Detection  bool // the WAF reached its blocking decision
	// WaitingPage: a FailBusy, FailTimeout or FailBodyBusy request answered with the
	// waiting page (FEAT-03 overlay, TrafficCounters.waiting_page_shown).
	WaitingPage bool
	Status      int
	// Upstream: 1 the proxy got no response (refused, reset, 502), 2 the
	// backend answered too late (504); 0 otherwise.
	Upstream    uint8
	BytesIn     int64
	BytesOut    int64
	Total       time.Duration
	UpstreamDur time.Duration
	Timed       bool // false for 101 upgrades and event streams
	// Rechecked: schild evaluated the request more than once; it still
	// counts once (FEAT-11, FEAT-13 amendment, TrafficCounters.rechecked).
	Rechecked bool
	Client    netip.Addr
	Country   string
	ASN       uint32
	ASOrg     string
	NetClass  string
	Rules     []string // rule ids of a detection
	// request ring (FEAT-11): the event written for the request (""
	// none), the CRS anomaly score, up to 3 matched rule ids (highest
	// severity first, also below the threshold), why a would_block was
	// passed, and whether the visitor's context is to be pinned (an
	// incident or an alert).
	EventID    string
	Score      int
	RingRules  [3]string
	NRingRules uint8
	WBReason   string
	Pin        bool
	Start      time.Time // request start (record time)
	// Crawler (FEAT-07): the crawler policy of the website alone decided the
	// outcome (blocked_crawler, or a would_block while observing or for an
	// allowlisted address that no WAF rule shares). Marked in the request
	// ring, where such a would_block is no alert.
	Crawler bool
}

// Upstream error kinds of Req.Upstream.
const (
	UpstreamOK uint8 = iota
	UpstreamError
	UpstreamTimeout
)

// shard is one stripe of the per-second accumulator; two buffers so the 1 Hz
// swap never waits for a merge.
type shard struct {
	mu  sync.Mutex
	cur *accum
	old *accum
	_   [40]byte // keep shards on separate cache lines
}

const nShards = 16

// recorder is the request path part of the monitor.
type recorder struct {
	shards [nShards]shard
	next   atomic.Uint32
	seed   maphash.Seed
	seen   *seenFilter
	tpl    tplCache
	dom    domainCache
	ua     *uaCache
	bots   *bots.Engine // bot catalogue and verification (FEAT-07, FEAT-11)
	// sites resolves the website of a request (FEAT-04); nil: no per-website
	// counters.
	sites *sites.Registry
	// ring is the request ring (FEAT-11); nil: off.
	ring *reqring.Ring
}

func newRecorder(now time.Time) *recorder {
	return newRecorderWithSites(now, sites.Slots, cm.SiteTopK)
}

func newRecorderWithSites(now time.Time, slots, siteTopK int) *recorder {
	r := &recorder{seed: maphash.MakeSeed(), seen: newSeenFilter(now.Unix() / 86400), bots: bots.Default()}
	r.ua = newUACache(r.bots)
	for i := range r.shards {
		r.shards[i].cur = newAccum(true, 2*cm.TopK, slots)
		r.shards[i].old = newAccum(true, 2*cm.TopK, slots)
		r.shards[i].cur.siteTop, r.shards[i].old.siteTop = siteTopK > 0, siteTopK > 0
		r.shards[i].cur.siteTopK, r.shards[i].old.siteTopK = siteTopK, siteTopK
	}
	r.tpl.init()
	r.dom.init()
	return r
}

// clientHash is the keyed hash of the client key (IPv4 address, IPv6 /64);
// the seed is random per process and never stored.
func (rc *recorder) clientHash(a netip.Addr) (uint64, bool) {
	if !a.IsValid() {
		return 0, false
	}
	a = a.Unmap()
	b := a.As16()
	if a.Is6() {
		for i := 8; i < 16; i++ {
			b[i] = 0
		}
	} else {
		b[0] = 4
	}
	return maphash.Bytes(rc.seed, b[:]), true
}

// recFacts is one classified request, held on the stack of record. It carries
// only value fields (indices, flags, the tally counters) and strings that
// point into the request: a helper that takes it never needs it on the heap.
type recFacts struct {
	ua        uaInfo
	bot       BotInfo
	uaClass   int
	refKey    string
	refLabel  string
	ep        string
	path      string
	ci, nc    int    // country and net class index
	mi, si    int    // method and status index
	h         uint64 // keyed client hash
	slot      int
	siteID    string
	stopped   int64 // 1 when the request was stopped by the gateway
	would     int64 // 1 when it was forwarded but would have been blocked
	det       int64 // 1 when the WAF detection is counted
	visitor   bool
	botClient bool
	fresh     bool
	pageView  bool
}

// classify builds the recFacts of one request (the ring gets its own copy).
func (rc *recorder) classify(q *Req) recFacts {
	r := q.R
	var f recFacts
	f.ua = rc.ua.classify(r.UserAgent())
	// FEAT-11: bot entry, category and verification of this request (bot
	// is what the request ring records).
	f.bot = BotInfo{ID: f.ua.id, Category: uint8(f.ua.bot), Verification: rc.bots.Verify(f.ua.id, q.Client)}
	f.uaClass = f.ua.class
	if f.bot.Verification == bots.VerVerified {
		f.uaClass = uaBotVerified
	}
	f.refKey, f.refLabel = referrerKey(r.Header.Get("Referer"), r.Host, rc.dom.registrable, rc.sites)
	f.ep = r.URL.EscapedPath()
	f.path = rc.tpl.template(f.ep)
	f.ci, f.nc = countryIndex(q.Country), netClassIndex(q.NetClass)
	f.mi, f.si = methodIndex(r.Method), statusIndex(q.Status)
	h, hasClient := rc.clientHash(q.Client)
	f.h = h
	// FEAT-04 amendment (contract/monitoring.Visitor): only a browser request
	// schild forwarded makes its client a visitor (unique, new, unique_day);
	// every non-browser request counts its client as a bot client. Stopped
	// and fail-closed browser requests count in neither.
	browser := f.ua.class == uaBrowser && f.ua.bot == botLikelyBrowser
	f.visitor = hasClient && browser && q.Class == Forwarded
	f.botClient = hasClient && !browser
	f.fresh = f.visitor && !rc.seen.seen(h)
	f.pageView = q.Class == Forwarded && r.Method == http.MethodGet && f.si == 1 && f.ua.bot == botLikelyBrowser && isDocument(r)
	f.stopped, f.would = classTally(q.Class, q.WouldBlock)
	if q.Detection {
		f.det = 1
	}
	f.slot = sites.NoSlot
	if rc.sites != nil {
		f.siteID, f.slot = rc.sites.Resolve(r.Host)
	}
	return f
}

// classTally maps a request class (and the would_block flag) to the
// stopped/would_block tallies shared by every breakdown.
func classTally(class Class, wouldBlock bool) (stopped, would int64) {
	switch class {
	case Forwarded:
		if wouldBlock {
			would = 1
		}
	case FailTimeout, FailBusy, FailNotReady, FailPanic, FailBodyBusy:
	default:
		stopped = 1
	}
	return stopped, would
}

func (rc *recorder) record(q *Req) {
	f := rc.classify(q)
	s := &rc.shards[rc.next.Add(1)%nShards]
	s.mu.Lock()
	rc.countShard(s.cur, q, &f)
	s.mu.Unlock()
	if rc.ring != nil {
		rc.toRing(q, f.ep, f.path, f.siteID, f.refKey, f.ua, f.bot, f.ci, f.nc, f.mi, f.pageView)
	}
}

// countShard adds one request to the gateway-level and the website-level
// parts of a shard accumulator (the caller holds the shard lock).
func (rc *recorder) countShard(a *accum, q *Req, f *recFacts) {
	countRequest(&a.c, q, f.si, f.would, f.det, f.pageView)
	histRequest(&a.hist, q)
	countDims(&a.dims, f)
	a.countClients(f)
	a.path.add(f.path, "", 1, f.stopped, f.would, f.det, 0)
	if q.ASN != 0 {
		a.asn.add(asnKey(q.ASN), q.ASOrg, 1, f.stopped, f.would, 0, 0)
	}
	a.ref.add(f.refKey, f.refLabel, 1, f.stopped, f.would, 0, 0)
	if q.Detection {
		addRules(a.rule, q.Rules, f)
	}
	if f.slot >= 0 {
		countSite(a.siteSlot(f.slot), q, f)
	}
}

// countDims counts the fixed-size gateway dimensions; the website top lists
// use the same rules in siteTop.incDims.
func countDims(d *dims, f *recFacts) {
	inc := func(x *dimCount) { x[0]++; x[1] += f.stopped; x[2] += f.would }
	inc(&d.country[f.ci])
	inc(&d.netClass[f.nc])
	inc(&d.uaClass[f.uaClass])
	inc(&d.method[f.mi])
	inc(&d.status[f.si])
	inc(&d.browser[f.ua.browser])
	inc(&d.os[f.ua.os])
	inc(&d.device[f.ua.device])
	inc(&d.bot[f.ua.bot])
}

// countClients records the client in the visitor (unique, fresh) or the bot
// client estimate of the gateway accumulator.
func (a *accum) countClients(f *recFacts) {
	if f.visitor {
		a.unique.add(f.h)
		if f.fresh {
			a.fresh.add(f.h)
		}
	} else if f.botClient {
		a.bots.add(f.h)
	}
}

// countSite counts the website part of a request (FEAT-04). siteAcc has neither
// dims nor a gateway country top list; the small enums and the top lists are
// mirrored in siteTop.
func countSite(st *siteAcc, q *Req, f *recFacts) {
	countRequest(&st.c, q, f.si, f.would, f.det, f.pageView)
	histRequest(&st.hist, q)
	if f.visitor {
		st.unique.add(f.h)
		if f.fresh {
			st.fresh.add(f.h)
		}
	} else if f.botClient {
		st.bots.add(f.h)
	}
	if t := st.top; t != nil {
		t.incDims(f)
		t.path.add(f.path, "", 1, f.stopped, f.would, f.det, 0)
		if q.ASN != 0 {
			t.asn.add(asnKey(q.ASN), q.ASOrg, 1, f.stopped, f.would, 0, 0)
		}
		t.country.add(countryCode(f.ci), "", 1, f.stopped, f.would, 0, 0)
		t.ref.add(f.refKey, f.refLabel, 1, f.stopped, f.would, 0, 0)
		if q.Detection {
			addRules(t.rule, q.Rules, f)
		}
	}
}

// incDims counts the fixed-size per-website dimensions of a request.
func (t *siteTop) incDims(f *recFacts) {
	inc := func(x *dimCount) { x[0]++; x[1] += f.stopped; x[2] += f.would }
	inc(&t.netClass[f.nc])
	inc(&t.uaClass[f.uaClass])
	inc(&t.method[f.mi])
	inc(&t.browser[f.ua.browser])
	inc(&t.os[f.ua.os])
	inc(&t.device[f.ua.device])
	inc(&t.bot[f.ua.bot])
}

// addRules counts the rule ids of a WAF detection.
func addRules(rule *topTable, ids []string, f *recFacts) {
	for _, id := range ids {
		rule.add(id, "", 1, f.stopped, f.would, 0, 0)
	}
}

// toRing hands the request to the request ring (FEAT-11): the entry lives on
// this stack frame and is copied into the writer's channel (no allocation).
func (rc *recorder) toRing(q *Req, ep, path, siteID, refKey string, ua uaInfo, bot BotInfo, ci, nc, mi int, pageView bool) {
	t := q.Start
	if t.IsZero() {
		t = time.Now().Add(-q.Total)
	}
	e := reqring.Entry{T: t.UnixMilli(), Client: q.Client, Site: siteID, Host: q.R.Host, UA: q.R.UserAgent(), RawPath: ep, Template: path,
		Referrer: refKey, EventID: q.EventID, Rules: q.RingRules, NRules: q.NRingRules, Status: uint16(min(max(q.Status, 0), 999)),
		ASN: q.ASN, Method: uint8(mi), NetClass: uint8(nc), UAClass: uint8(ua.class), Browser: uint8(ua.browser), OS: uint8(ua.os),
		Device: uint8(ua.device), BotCat: bot.Category, Bot: bot.ID, Verif: bot.Verification, PageView: pageView, Pin: q.Pin, Dur: uint8(cm.BucketOf(ms(q.Total))),
		Score: uint16(min(max(q.Score, 0), 10000)), BytesOut: uint32(min(max(q.BytesOut, 0), math.MaxUint32)), WBReason: reqring.WBReasonIndex(q.WBReason),
		Outcome: ringOutcome(q), Crawler: q.Crawler}
	if ci < nCountries-1 {
		e.Country = [2]byte{byte('A' + ci/26), byte('A' + ci%26)}
	}
	rc.ring.Add(&e)
}

// ringOutcome maps the class of a request to its RequestOutcome.
func ringOutcome(q *Req) uint8 {
	switch q.Class {
	case Forwarded:
		if q.WouldBlock {
			return reqring.OutWouldBlock
		}
		return reqring.OutPassed
	case BlockedWAF:
		return reqring.OutBlockedWAF
	case BlockedBehaviour, Challenged:
		return reqring.OutBlockedBehaviour
	case RateLimited:
		return reqring.OutRateLimited
	case RejectedLimit:
		return reqring.OutRejectedLimit
	case BlockedCrawler:
		return reqring.OutBlockedCrawler
	}
	return reqring.OutFailClosed
}

func ms(d time.Duration) float64 { return float64(d) / 1e6 }

// isDocument: Sec-Fetch-Dest document, or without it an Accept naming text/html.
func isDocument(r *http.Request) bool {
	if d := r.Header.Get("Sec-Fetch-Dest"); d != "" {
		return d == "document"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// asnKey: small ASNs come from a table, so the common case does not allocate.
func asnKey(n uint32) string {
	if n < uint32(len(asnStrings)) {
		return asnStrings[n]
	}
	return formatUint(n)
}

var asnStrings = func() []string {
	out := make([]string, 65536)
	for i := range out {
		out[i] = formatUint(uint32(i))
	}
	return out
}()

func formatUint(n uint32) string {
	var b [10]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
		if n == 0 {
			break
		}
	}
	return string(b[i:])
}

// swap hands the per-second accumulator of every shard to fn and resets it
// afterwards; the request path keeps counting into the other buffer.
func (rc *recorder) swap(fn func(*accum)) {
	for i := range rc.shards {
		s := &rc.shards[i]
		s.mu.Lock()
		s.cur, s.old = s.old, s.cur
		s.mu.Unlock()
		fn(s.old)
		s.old.reset()
	}
}

// boundedCache maps strings to computed values, bounded in entries and in
// bytes: keys longer than cacheKeyMax are computed and never stored, and a
// stripe that reaches cacheStripeMax entries or cacheStripeBytes starts
// over. A flood of distinct or long keys costs CPU, never memory (FEAT-11
// measurement finding 4: raw paths as keys grew to 1.2 GB). A hit does not
// allocate.
type boundedCache[V ~string] struct {
	stripes [16]struct {
		mu    sync.RWMutex
		m     map[string]V
		bytes int
	}
}

const (
	cacheStripeMax   = 2048
	cacheStripeBytes = 128 << 10 // keys plus values: at most 2 MiB per cache
	cacheKeyMax      = 256
)

func (t *boundedCache[V]) init() {
	for i := range t.stripes {
		t.stripes[i].m = make(map[string]V, 256)
	}
}

func (t *boundedCache[V]) get(k string, compute func(string) V) V {
	if len(k) > cacheKeyMax {
		return compute(k)
	}
	st := &t.stripes[(len(k)+int(k[len(k)-1]))%len(t.stripes)]
	st.mu.RLock()
	v, ok := st.m[k]
	st.mu.RUnlock()
	if ok {
		return v
	}
	v = compute(k)
	size := len(k) + len(v) + 48 // map entry and string headers
	st.mu.Lock()
	if len(st.m) >= cacheStripeMax || st.bytes+size > cacheStripeBytes {
		clear(st.m)
		st.bytes = 0
	}
	if _, dup := st.m[k]; !dup {
		st.m[strings.Clone(k)] = v
		st.bytes += size
	}
	st.mu.Unlock()
	return v
}

// tplCache caches path templates (pathtpl allocates).
type tplCache struct{ c boundedCache[string] }

func (t *tplCache) init() { t.c.init() }

// tplInputMax: a longer path is templated from its first bytes only; the
// template itself is cut at pathtpl.MaxLen anyway.
const tplInputMax = 2 * pathtpl.MaxLen

func (t *tplCache) template(p string) string {
	if p == "" || p == "/" {
		return "/"
	}
	if len(p) > tplInputMax {
		p = p[:tplInputMax]
	}
	return t.c.get(p, pathtpl.Template)
}

// domainCache caches registrable domains of referrer hosts ("" = none).
type domainCache struct{ c boundedCache[string] }

func (d *domainCache) init() { d.c.init() }

func (d *domainCache) registrable(h string) string {
	return d.c.get(h, func(h string) string {
		r, err := publicsuffix.EffectiveTLDPlusOne(h)
		if err != nil {
			return ""
		}
		return r
	})
}
