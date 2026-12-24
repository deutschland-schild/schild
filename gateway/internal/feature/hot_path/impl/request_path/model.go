// The gate itself: the runtime settings, the modules it asks, the shared counters and the
// response writer that every request gets.

package request_path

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
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/attribution"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/request_counters"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// Settings can change at runtime (dashboard) and are swapped atomically.
type Settings struct {
	Mode   string
	Limits hard_limits.Limits
	// Body are the body limits of ADR-0003 (bodylimit). Unset values take the
	// defaults, MaxInFlight bodylimit.FallbackInFlight.
	Body bodylimit.Limits
	// Requests are the limits of waiting requests of ADR-0003. Unset values take the
	// defaults, Max bodylimit.FallbackWaitingRequests.
	Requests bodylimit.RequestLimits
	Resolver *clientip.Resolver
	// EventsPerSecond: unremarkable requests are recorded up to this rate,
	// above it only SampleRate of them.
	EventsPerSecond int
	SampleRate      float64
}

// Modules are the modules the gate asks for each request.
type Modules struct {
	Geo       geo.CalledFromHotPath
	Allowlist allowlist.CalledFromHotPath
	// AccessLock comes before everything that could pass a request on (FEAT-09).
	AccessLock accesslock.CalledFromHotPath
	Crawlers   crawlers.CalledFromHotPath
	// BlockedAddresses is not asked for an own address.
	BlockedAddresses blocked_addresses.CalledFromHotPath
	// Behaviour is not asked for a client without a known address.
	Behaviour  behaviour.CalledFromHotPath
	HumanCheck humancheck.CalledFromHotPath
	// Group decides about the readiness, not about a request.
	Group cluster.CalledFromHotPath

	// WAF runs the requests through the rules (FEAT-02). waf.NoWAF: no
	// module of the build does, and requests pass only while Gate.RulesOff says so.
	WAF waf.CalledFromHotPath
	// Events draws the numbers of incidents. events.NoEvents: nobody writes an event, so no
	// request is Logged.
	Events events.CalledFromHotPath
	// Finished are those who listen to the end of every request, in no order.
	Finished []hot_path.FinishedStage
}

// NoModules is a build without any of them.
func NoModules() Modules {
	return Modules{
		Geo:              geo.NoGeo,
		Allowlist:        allowlist.NoAllowlist,
		AccessLock:       accesslock.NoAccessLocks,
		Crawlers:         crawlers.NoCrawlers,
		BlockedAddresses: blocked_addresses.NoBlockedAddresses,
		Behaviour:        behaviour.NoBehaviour,
		HumanCheck:       humancheck.NoHumanCheck,
		Group:            cluster.NoCluster,
		WAF:              waf.NoWAF,
		Events:           events.NoEvents,
	}
}

// nobodyInspects: the build has no module with rules. One that has none yet is
// there all the same.
func (m *Modules) nobodyInspects() bool { return m.WAF == waf.NoWAF }

func (m *Modules) nobodyWritesEvents() bool { return m.Events == events.NoEvents }

// Gate is the request handler. Guarantees (ADR-0003): a request that could not
// be inspected never reaches the backend (limits reject it, an inspection that
// failed is answered 503); storage is never in the request path; the modules are
// read once per request, so a reload never affects a request in flight.
type Gate struct {
	// RulesOff reports that the operator switched every rule repository off.
	// Only then may a request pass without the module schild.waf; nil: never.
	RulesOff func() bool
	// Counters count since the start.
	Counters *request_counters.RequestCounters
	Metrics  *metrics.Metrics
	// Attribution finds out who sent a request, and for which website.
	Attribution attribution.Attribution
	Log         *slog.Logger
	Now         func() time.Time
	// mods are the modules of the config that runs (UseModules).
	mods atomic.Pointer[Modules]

	// waitingOff is waiting_page.enabled false (FEAT-03; the default is on).
	waitingOff atomic.Bool
	// jitter overrides the Retry-After draw of the waiting page decision (tests only).
	jitter func() uint32

	settings  atomic.Pointer[Settings]
	admission admission.Admission
	streams   openStreams
	ready     atomic.Bool
	rate      struct {
		mu     sync.Mutex
		second int64
		n      int
	}
}

// UseModules puts the modules of a config in place of those of the config
// before. A request keeps the ones it began with.
func (g *Gate) UseModules(m Modules) { g.streams.useModules(&g.mods, &m) }

// Modules are those of the config that runs.
func (g *Gate) Modules() Modules { return *g.mods.Load() }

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
	status   int
	wrote    bool
	bytes    int64
	upstream hot_path.UpstreamFailure // NoteUpstream
	// forwarding: the request went to the next handler (backend); its
	// response headers lose a Schild-Waiting marker (stripMarker) unless
	// own is set.
	forwarding bool
	// stream is set for a request that asks for a WebSocket (followStream).
	stream *openStream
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
	if s.stream != nil && s.stream.extendedConnect && code == http.StatusOK {
		s.stream.begin()
	}
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if !s.wrote {
		s.stripMarker()
		s.status, s.wrote = http.StatusOK, true
	}
	if s.stream != nil {
		s.stream.noteWritten(b)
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
		conn, rw, err := h.Hijack()
		if err != nil || s.stream == nil {
			return conn, rw, err
		}
		s.stream.begin()
		return &streamConn{Conn: conn, stream: s.stream}, rw, nil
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
			s.upstream = hot_path.UpstreamTooSlow
		} else {
			s.upstream = hot_path.UpstreamUnreachable
		}
	}
}
