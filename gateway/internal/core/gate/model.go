// Request-path state of the gate: the runtime settings, the shared counters,
// the rule-repository lookup, the per-request info record and the response
// writer wrapper that every later stage reads.

package gate

import (
	"bufio"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/core/stats"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// Settings can change at runtime (dashboard) and are swapped atomically.
type Settings struct {
	Mode   string
	Limits waf.Limits
	// Body are the body limits of ADR-0003 (bodylimit). Unset values take the
	// defaults, MaxInFlight bodylimit.FallbackInFlight.
	Body bodylimit.Limits
	// Requests are the limits of waiting requests of ADR-0003. Unset values take the
	// defaults, Max bodylimit.FallbackWaitingRequests.
	Requests    bodylimit.RequestLimits
	EvalTimeout time.Duration
	Resolver    *clientip.Resolver
	// EventsPerSecond: unremarkable requests are recorded up to this rate,
	// above it only SampleRate of them.
	EventsPerSecond int
	SampleRate      float64
}

// Counters are the in-memory statistics shared with the dashboard.
type Counters struct {
	Rolling stats.Rolling
	Hits    *stats.Hits
	Latency stats.Latency
}

// Modules are the modules the gate asks for each request.
type Modules struct {
	// Guards answer requests themselves, asked in this order.
	Guards []modules.Guard
	// Allowlist knows the own addresses.
	Allowlist allowlist.Allowlist
	// Crawlers is the crawler policy of the websites (FEAT-07), nil without
	// its module.
	Crawlers crawlers.CrawlerControl
	// HumanCheck is browser verification and Under Attack (ADR-0017 v1_cut),
	// nil without the module.
	HumanCheck humancheck.HumanCheck
	// Geo knows the country and the network of an address, nil without its
	// module.
	Geo geo.Geo
	// Bots tells who a client claims to be and whether that is true. nil
	// without its module: then nobody is verified and nobody an impersonator.
	Bots bots.BotMatcher
	// WAF inspects the requests (FEAT-02). nil: its module is not in the
	// build, and requests pass only while Gate.RulesOff says so.
	WAF waf.WAF
	// Behaviour holds the scenarios over several requests, the rate limits and
	// the blocks of clients (FEAT-04 to FEAT-06), nil without its module.
	Behaviour behaviour.Behaviour
	// Monitoring counts every finished request (FEAT-11). nil: its module is not
	// in the build, or monitoring.enabled is false.
	Monitoring monitoring.CountsRequests
}

// UseModules puts the modules of a config in place of those of the config
// before. A request keeps the ones it began with.
func (g *Gate) UseModules(m Modules) { g.mods.Store(&m) }

// NewCounters returns empty counters.
func NewCounters() *Counters {
	return &Counters{Hits: stats.NewHits()}
}

// Gate is the request handler. Guarantees (ADR-0003): a request that could not
// be inspected never reaches the backend (limits reject it, an eval_timeout_ms
// overrun is answered 503 and cancelled); WAF work is bounded by a fixed
// number of evaluation slots (EvalLimits) and no slot within a short wait is
// a 503; storage is never in the request path; the WAF instance is read once
// per request, so a rule swap never affects a request in flight.
type Gate struct {
	// InService, when set, also has to hold for ReadyPath to answer 200:
	// a node of a group is out of service until its first sync and while
	// it drains (ADR-0010). Set before the gate serves.
	InService func() bool
	// Leaving, when set, reports that this node left traffic and stops
	// soon (the drain delay of a node of a group). Every answer then asks
	// the client to close the connection, so a client that keeps
	// connections open through a balancer leaves before the node stops
	// and none of its requests is cut (finding F3 of the lab measurement).
	// On HTTP/2 the server turns the header into a GOAWAY.
	Leaving func() bool
	// RulesOff reports that the operator switched every rule repository off.
	// Only then may a request pass without Modules.WAF; nil: never.
	RulesOff   func() bool
	Events     *eventlog.Log
	Counters   *Counters
	Metrics    *metrics.Metrics
	Exceptions *Exceptions
	// Proxies notices a proxy in front that is not trusted (FEAT-01).
	Proxies proxyWatch
	Log     *slog.Logger
	Now     func() time.Time
	// TestHook runs inside the timed WAF phases (tests only).
	TestHook func(phase string)
	// Summary counts every request into hourly summaries without IPs.
	Summary func(outcome, country string, t time.Time)
	// Sites resolves the website of an incident (v0.5, FEAT-04) and the
	// website name of the waiting page (FEAT-03).
	Sites *sites.Registry
	// mods are the modules of the config that runs (UseModules).
	mods atomic.Pointer[Modules]

	// waitingOff is waiting_page.enabled false (FEAT-03; the default is on).
	waitingOff atomic.Bool
	// siteID and jitter override the website lookup and the Retry-After
	// draw of the waiting page decision (tests only).
	siteID func(host string) string
	jitter func() uint32

	settings   atomic.Pointer[Settings]
	incidents  chan *store.Incident
	flushes    chan chan struct{} // FlushIncidents requests
	agg        *aggregator        // ADR-0011 incident aggregation
	drops      ratelog.Limiter    // "incident queue full" (ADR-0011 section 5)
	storeErrs  ratelog.Limiter    // "store incident"
	hitErrs    ratelog.Limiter    // "store incident hits"
	evals      atomic.Pointer[evalPool]
	bodies     bodyLimiter
	sessionKey []byte
	ready      atomic.Bool
	rate       struct {
		mu     sync.Mutex
		second int64
		n      int
	}
}

type reqInfo struct {
	mods         *Modules
	start        time.Time
	eventID      string
	requestID    string // X-Request-Id of a trusted proxy, else the event id
	client       clientip.Result
	geo          modules.GeoInfo
	allow        string
	allowWebsite bool
	analysis     *waf.Analysis
	wafTime      time.Duration
	limit        *waf.LimitError
	decision     decide.Output
	hits         []decide.Hit
	status       int
	incident     string
	mode         string
	sampled      bool
	params       []string
	evaluated    bool
	// FEAT-05
	watched   behaviour.WatchedRequest // nil: the behaviour module does not follow it
	stopped   bool                     // answered by a module
	forwarded bool
	// Monitoring (FEAT-11): the response writer and body counter live in the
	// request info, so counting adds no allocation.
	sw          statusWriter
	body        countingBody
	upstreamDur time.Duration
	notReady    bool
	wouldRL     bool // an exceeded rate limit was only observed
	// waiting: answered with the waiting page (FEAT-03): no incident, and its
	// event is sampled like an unremarkable request.
	waiting bool
	// closeNow: a refused body under memory pressure ends its connection with
	// the answer (closeRefused, ADR-0003).
	closeNow bool
	// quiet: refused by the body limits (ADR-0003): no incident, and its event is
	// sampled like an unremarkable request.
	quiet bool
	// admission counts this request's body while it is read (ADR-0003).
	admission *admission
	// waitAdmission counts this request until it ended (ADR-0003).
	waitAdmission *requestAdmission
	// ADR-0011: joined is a WAF or limit block that joined the open incident of
	// its aggregate key (no row of its own).
	joined bool
	aggKey aggKey
	// FEAT-11, FEAT-13 amendment: the request's re-check state (Caddy adapter; nil in
	// proxy mode), this evaluation's place in it and whether it left it;
	// the request as inspected; rechecked and checkedPaths of the combined
	// record (combine).
	recheck      *Recheck
	seq          int
	left         bool
	req          *http.Request
	rechecked    bool
	checkedPaths []string
	// end and timed are taken when the evaluation finishes (the record may
	// be written after the response, see Recheck).
	end   time.Time
	timed bool
	// FEAT-07 crawler control: crawlerNone, crawlerWould or crawlerBlocked,
	// the rule that hit as sources, the reason of a would_block, and whether
	// the outcome would_block is the crawler rule's alone (crawlerOutcome).
	crawler        uint8
	crawlerSources []string
	crawlerReason  string
	crawlerOnly    bool
	// site is the website of the request once reqSite looked it up, or
	// the website of the Caddy route from the start (ServeRouted).
	site      string
	siteKnown bool
}

// countingBody counts the request body bytes the gate reads (bytes_in).
type countingBody struct {
	rc io.ReadCloser
	n  int64
	// ended: the body gave its end or an error, nothing is left to drain.
	ended bool
}

func (c *countingBody) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	c.n += int64(n)
	c.ended = c.ended || err != nil
	return n, err
}

func (c *countingBody) Close() error { return c.rc.Close() }

type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
	bytes  int64
	// upstream: monitoring.UpstreamError or UpstreamTimeout when the proxy
	// got no (timely) answer (NoteUpstream).
	upstream uint8
	// forwarding: the request went to the next handler (backend); its
	// response headers lose a Schild-Waiting marker (stripMarker) unless
	// own is set.
	forwarding bool
	// own: a schild handler further down the chain (a re-check, FEAT-11, FEAT-13) wrote
	// its own waiting answer through this writer (markOwn).
	own bool
}

func (s *statusWriter) WriteHeader(code int) {
	s.stripMarker()
	if !s.wrote {
		s.status, s.wrote = code, true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if !s.wrote {
		s.stripMarker()
		s.status, s.wrote = http.StatusOK, true
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += int64(n)
	return n, err
}

func (s *statusWriter) Flush() {
	if !s.wrote {
		s.stripMarker() // a flush sends the headers
	}
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := s.ResponseWriter.(http.Hijacker); ok {
		// A proxy writes the 101 headers itself after the hijack.
		s.stripMarker()
		s.status, s.wrote = http.StatusSwitchingProtocols, true
		return h.Hijack()
	}
	return nil, nil, errors.New("hijack not supported")
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// NoteStatus records the status that an outer handler will write for this
// response (Caddy's error handling, ADR-0014 ingress mode) when the next
// handler returned an error without writing. w is the writer the gate passed
// to the next handler; other writers are ignored.
func NoteStatus(w http.ResponseWriter, code int) {
	if s, ok := w.(*statusWriter); ok && !s.wrote {
		s.status = code
	}
}

// NoteUpstream records that the proxy got no response (status 502 or any
// other handler error) or none in time (504) for this request (FEAT-11
// upstream_errors, upstream_timeouts). A 5xx the app itself sends is not an
// upstream error. w is the writer the gate passed to the next handler.
func NoteUpstream(w http.ResponseWriter, status int) {
	if s, ok := w.(*statusWriter); ok {
		if status == http.StatusGatewayTimeout {
			s.upstream = monitoring.UpstreamTimeout
		} else {
			s.upstream = monitoring.UpstreamError
		}
	}
}
