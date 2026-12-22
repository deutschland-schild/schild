package impl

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
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl/request_ring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/pathtpl"
	"github.com/deutschland-schild/schild/gateway/internal/lib/uaclass"
	"golang.org/x/net/publicsuffix"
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
	// ua holds the bot catalogue (FEAT-07, FEAT-11) with the cache of its
	// answers. A reload replaces both (UseBots).
	ua atomic.Pointer[uaCache]
	// sites resolves the website of a request (FEAT-04); nil: no per-website
	// counters.
	sites *sites.Registry
	// ring is the request ring (FEAT-11); nil: off.
	ring *request_ring.Ring
}

func newRecorderWithSites(now time.Time, slots, siteTopK int) *recorder {
	r := &recorder{seed: maphash.MakeSeed(), seen: newSeenFilter(now.Unix() / 86400)}
	r.ua.Store(newUACache(noBots{}))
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
	ua        uaclass.Info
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
func (rc *recorder) classify(q *monitoring.Request) recFacts {
	r := q.R
	var f recFacts
	known := rc.ua.Load()
	f.ua = known.classify(r.UserAgent())
	// FEAT-11: bot entry, category and verification of this request (bot
	// is what the request ring records).
	f.bot = BotInfo{ID: f.ua.ID, Category: uint8(f.ua.Bot), Verification: known.bots.Verify(f.ua.ID, q.Client)}
	f.uaClass = f.ua.Class
	if f.bot.Verification == reqring.VerifVerified {
		f.uaClass = uaclass.ClassBotVerified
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
	browser := f.ua.Class == uaclass.ClassBrowser && f.ua.Bot == uaclass.BotLikelyBrowser
	f.visitor = hasClient && browser && q.Class == monitoring.Forwarded
	f.botClient = hasClient && !browser
	f.fresh = f.visitor && !rc.seen.seen(h)
	f.pageView = q.Class == monitoring.Forwarded && r.Method == http.MethodGet && f.si == 1 && f.ua.Bot == uaclass.BotLikelyBrowser && isDocument(r)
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
func classTally(class monitoring.Class, wouldBlock bool) (stopped, would int64) {
	switch class {
	case monitoring.Forwarded:
		if wouldBlock {
			would = 1
		}
	case monitoring.FailTimeout, monitoring.FailBusy, monitoring.FailNotReady, monitoring.FailPanic, monitoring.FailBodyBusy:
	default:
		stopped = 1
	}
	return stopped, would
}

func (rc *recorder) record(q *monitoring.Request) {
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
func (rc *recorder) countShard(a *accum, q *monitoring.Request, f *recFacts) {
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
	inc(&d.browser[f.ua.Browser])
	inc(&d.os[f.ua.OS])
	inc(&d.device[f.ua.Device])
	inc(&d.bot[f.ua.Bot])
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
func countSite(st *siteAcc, q *monitoring.Request, f *recFacts) {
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
	inc(&t.browser[f.ua.Browser])
	inc(&t.os[f.ua.OS])
	inc(&t.device[f.ua.Device])
	inc(&t.bot[f.ua.Bot])
}

// addRules counts the rule ids of a WAF detection.
func addRules(rule *topTable, ids []string, f *recFacts) {
	for _, id := range ids {
		rule.add(id, "", 1, f.stopped, f.would, 0, 0)
	}
}

// toRing hands the request to the request ring (FEAT-11): the entry lives on
// this stack frame and is copied into the writer's channel (no allocation).
func (rc *recorder) toRing(q *monitoring.Request, ep, path, siteID, refKey string, ua uaclass.Info, bot BotInfo, ci, nc, mi int, pageView bool) {
	t := q.Start
	if t.IsZero() {
		t = time.Now().Add(-q.Total)
	}
	e := reqring.Entry{T: t.UnixMilli(), Client: q.Client, Site: siteID, Host: q.R.Host, UA: q.R.UserAgent(), RawPath: ep, Template: path,
		Referrer: refKey, EventID: q.EventID, Rules: q.RingRules, NRules: q.NRingRules, Status: uint16(min(max(q.Status, 0), 999)),
		ASN: q.ASN, Method: uint8(mi), NetClass: uint8(nc), UAClass: uint8(ua.Class), Browser: uint8(ua.Browser), OS: uint8(ua.OS),
		Device: uint8(ua.Device), BotCat: bot.Category, Bot: bot.ID, Verif: bot.Verification, PageView: pageView, Pin: q.Pin, Dur: uint8(cm.BucketOf(ms(q.Total))),
		Score: uint16(min(max(q.Score, 0), 10000)), BytesOut: uint32(min(max(q.BytesOut, 0), math.MaxUint32)), WBReason: reqring.WBReasonIndex(q.WBReason),
		Outcome: ringOutcome(q), Crawler: q.Crawler}
	if ci < nCountries-1 {
		e.Country = [2]byte{byte('A' + ci/26), byte('A' + ci%26)}
	}
	rc.ring.Add(&e)
}

// ringOutcome maps the class of a request to its RequestOutcome.
func ringOutcome(q *monitoring.Request) uint8 {
	switch q.Class {
	case monitoring.Forwarded:
		if q.WouldBlock {
			return reqring.OutWouldBlock
		}
		return reqring.OutPassed
	case monitoring.BlockedWAF:
		return reqring.OutBlockedWAF
	case monitoring.BlockedBehaviour, monitoring.Challenged:
		return reqring.OutBlockedBehaviour
	case monitoring.RateLimited:
		return reqring.OutRateLimited
	case monitoring.RejectedLimit:
		return reqring.OutRejectedLimit
	case monitoring.BlockedCrawler:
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
