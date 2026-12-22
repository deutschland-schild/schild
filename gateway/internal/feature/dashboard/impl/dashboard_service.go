// Package impl serves the client dashboard API (/api/v0, contracts/api/
// client-dashboard.openapi.yaml) and the embedded dashboard UI on the
// dashboard port (default 127.0.0.1:8788, never on the proxy port).
//
// Security: login with an argon2id password (first password needs the
// one-time setup code from the server log, also from localhost),
// session cookie HttpOnly + SameSite=Strict (+ Secure whenever the browser
// came over HTTPS, FEAT-12), X-CSRF-Token on every change, Origin check, Host
// check against DNS rebinding (dashboard.allowed_hosts), login rate limit,
// strict CSP, no third-party requests. Full visitor IPs are shown here (E7);
// nothing in this API is ever sent anywhere.
package impl

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// DashboardService is the dashboard of one config: its API, its pages and its
// listener. With dashboard.enabled false it does not listen, and still answers what
// the agent API and the integration API ask of it (modules.Pages).
type DashboardService struct {
	// dependencies
	core modules.SchildCore
	modules.ForDashboard
	St     *store.Store
	Events *eventlog.Log
	Config func() *config.Site
	Log    *slog.Logger
	// Audit is the audit log (FEAT-16): every writing operation notes its
	// entry in the transaction of its change. Nil in tests of a part: the
	// change happens without an entry.
	Audit *auditlog.Log
	// Sites are the websites of this gateway (v0.5, FEAT-04).
	Sites   *sites.Registry
	Started time.Time
	// Listen is listen.dashboard; its host passes the Host check (FEAT-12).
	Listen string
	// Now is the clock of the tests, nil: time.Now.
	Now func() time.Time

	// instantiated
	listener *dashboardListener // nil: the dashboard does not listen
	// Of other modules, taken by findModules. Each is nil in a build without the
	// module: Monitor and Requests with monitoring off as well.
	find sync.Once
	// Monitor is FEAT-11 (v0.4 tag monitoring); nil answers 409 monitoring_off.
	Monitor monitoring.Monitor
	// Requests is the request ring (FEAT-11); nil: off, 409 requests_off.
	Requests reqring.Requests
	// Repos are the rule repositories (ADR-0004); nil answers 404.
	Repos modules.RuleRepositories
	bots  modules.Bots
	geo   modules.Geo
	// GeoOf looks up an address for createBlock (FEAT-10): the net class of a
	// shared one needs a confirmation.
	GeoOf func(ip netip.Addr) events.Geo
	// streamCheck is the keep-alive interval of the event stream, which
	// also re-checks the session (0: 15 s; tests shorten it).
	streamCheck time.Duration

	// state
	*DashboardState
	// fp caches the possible false positives per website (AlertItem).
	fp       fpCache
	stopOnce sync.Once
	stopping chan struct{} // closed by EndCalls or Stop
}

// DashboardState is what a reload must not lose: the attempts to log in, the
// password checks that run, and since when each reason of the overview holds.
// During a reload two configs work on it. The sessions lie in schild.db.
type DashboardState struct {
	mu           sync.Mutex
	reasonsSince map[string]time.Time
	// loginFails holds the password and setup code attempts per key (see
	// attempt): failed ones and the ones still being checked.
	loginFails map[string][]time.Time
	// hashes bounds the password checks running at once (maxHashes).
	hashes chan struct{}
}

// NewDashboardService makes the dashboard of a config and binds its address, so
// that an address it cannot have refuses the config. It counts on in st, which a
// reload hands from one config to the next.
func NewDashboardService(c modules.SchildCore, st *DashboardState) (*DashboardService, error) {
	s := &DashboardService{core: c, ForDashboard: c.ForDashboard(), St: c.Store, Events: c.Events, Config: c.Config, Log: c.Log,
		Audit: c.Audit, Sites: c.Sites, Started: c.Started, Listen: c.Config().Listen.Dashboard,
		DashboardState: st, stopping: make(chan struct{})}
	s.GeoOf = s.geoOf
	if *c.Config().Dashboard.Enabled && c.Listen != nil {
		var err error
		if s.listener, err = listenDashboard(c.Listen, s.Listen, c.Config().Dashboard.TLS, c.Log); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// NewDashboardState returns the state of a gateway that starts.
func NewDashboardState() *DashboardState {
	return &DashboardState{reasonsSince: map[string]time.Time{}, loginFails: map[string][]time.Time{}, hashes: make(chan struct{}, maxHashes)}
}

// findModules takes what the dashboard shows of other modules, when all modules
// of the config are there.
func (s *DashboardService) findModules() {
	s.find.Do(func() {
		if s.core.Services == nil {
			return // tests of a part
		}
		// Two of a kind are refused with their config.
		if m, ok, _ := modules.Find[modules.Monitoring](s.core); ok {
			// A nil *T in an interface is not nil, so each is looked at.
			if n := m.Numbers(); n != nil {
				s.Monitor = n
			}
			if r := m.Requests(); r != nil {
				s.Requests = r
			}
		}
		if m, ok, _ := modules.Find[modules.Rules](s.core); ok {
			s.Repos = m
		}
		s.bots, _, _ = modules.Find[modules.Bots](s.core)
		s.geo, _, _ = modules.Find[modules.Geo](s.core)
	})
}

func (s *DashboardService) geoOf(ip netip.Addr) events.Geo {
	s.findModules()
	g := modules.UnknownGeo
	if s.geo != nil {
		g = s.geo.Lookup(ip)
	}
	return events.Geo{Country: g.Country, ASN: g.ASN, ASOrg: g.ASOrg, NetClass: g.NetClass}
}

func (s *DashboardService) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Start serves the dashboard on the address NewDashboardService bound.
func (s *DashboardService) Start() {
	l := s.listener
	if l == nil {
		return
	}
	dashboard.WarnExposed(s.Log, s.Config())
	l.srv = &http.Server{Addr: s.Listen, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		err := l.srv.Serve(l.ln)
		select {
		case <-s.stopping:
			return
		default:
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.Log.Error("listener stopped (request handling is not affected)", "listener", "dashboard", "addr", s.Listen, "err", err)
		}
	}()
}

// EndCalls waits for the calls that run (modules.AnswersCalls).
func (s *DashboardService) EndCalls(ctx context.Context) {
	s.endStreams()
	if l := s.listener; l != nil && l.srv != nil {
		_ = l.srv.Shutdown(ctx)
	}
}

// Stop ends the listener. Calls on their way get their answer; the live streams
// end, and the browser opens them again.
func (s *DashboardService) Stop() {
	s.endStreams()
	if l := s.listener; l != nil && l.srv != nil {
		modules.StopServer(l.ln, l.srv)
	}
}

func (s *DashboardService) endStreams() { s.stopOnce.Do(func() { close(s.stopping) }) }

// Discard gives back the address of a config that was refused before Start. After
// Start it does nothing.
func (s *DashboardService) Discard() {
	if l := s.listener; l != nil && l.srv == nil {
		_ = l.ln.Close()
	}
}

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*DashboardState) Destruct() error { return nil }

var (
	_ modules.SchildService = (*DashboardService)(nil)
	_ modules.Pages         = (*DashboardService)(nil)
	_ modules.AnswersCalls  = (*DashboardService)(nil)
)
