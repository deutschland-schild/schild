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
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	dashboardconfig "github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// DashboardService is the dashboard of one config:
//
//   - NewDashboardService binds the address, so one it cannot have refuses the config
//   - Start serves the pages and the API on it
//   - Stop ends that. Calls on their way get their answer
//
// Switched off (enabled false) it does not listen, and still answers what the agent API
// and the integration API ask of it (dashboard.Pages).
type DashboardService struct {
	// dependencies
	core modules.SchildCore
	modules.ForDashboard
	store  *store.Store
	events *eventlog.Log
	config func() *config.Site
	log    *slog.Logger
	// settings are those of this config; the zero value in tests of a part.
	settings dashboardconfig.DashboardConfig
	// audit takes the entry of a change in the transaction of that change
	// (FEAT-16). Nil in tests of a part: the change happens without an entry.
	audit     *auditlog.Log
	sites     *sites.Registry
	startedAt time.Time // of the gateway, not of this config
	// listenAddress is settings.Listen; its host passes the check of the host name
	// (FEAT-12).
	listenAddress string
	testClock     func() time.Time // nil: time.Now

	// instantiated
	listener *dashboardListener // nil: the dashboard does not listen
	// Of other modules, taken by findModules. Each is nil in a build without the
	// module: monitor and requestRing with monitoring off as well.
	findModulesOnce  sync.Once
	monitor          monitoring.Monitor       // nil answers 409 monitoring_off
	requestRing      reqring.Requests         // nil answers 409 requests_off
	RuleRepositories ruleset.RuleRepositories // nil answers 404
	bots             bots.Bots
	geo              geo.Geo
	// GeoOf looks up an address for createBlock (FEAT-10): the net class of a
	// shared one needs a confirmation.
	GeoOf func(ip netip.Addr) events.Geo
	// streamCheckInterval is the time between two keep-alives of an open stream,
	// which also check its session again. 0: 15 s.
	streamCheckInterval time.Duration

	// state
	state          *DashboardState
	falsePositives falsePositiveCache
	stopOnce       sync.Once
	stopping       chan struct{} // closed by EndCalls or Stop
}

// DashboardState is what a reload must not lose: the attempts to log in, the
// password checks that run, and since when each reason of the overview holds.
// During a reload two configs work on it. The sessions lie in schild.db.
type DashboardState struct {
	lock         sync.Mutex           // of both maps
	reasonsSince map[string]time.Time // by the code of the reason
	// attempts to give a password or the setup code, by the key of takeAttempt: failed
	// ones and those still being checked.
	attempts map[string][]time.Time
	// passwordChecks has room for those that run at once (maxPasswordChecks).
	passwordChecks chan struct{}
}

// NewDashboardService binds the address and serves nothing yet. A config that is refused
// afterwards gives it back with Discard.
func NewDashboardService(settings dashboardconfig.DashboardConfig, c modules.SchildCore, state *DashboardState) (*DashboardService, error) {
	listener := ListenerOf(settings)
	s := &DashboardService{core: c, ForDashboard: c.ForDashboard(), store: c.Store, events: c.Events, config: c.Config, log: c.Log, settings: settings,
		audit: c.Audit, sites: c.Sites, startedAt: c.Started, listenAddress: listener.Address,
		state: state, stopping: make(chan struct{})}
	s.GeoOf = s.lookUpGeo
	if listener.Enabled && c.Listen != nil {
		var err error
		if s.listener, err = listenDashboard(c.Listen, listener, c.Log); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func NewDashboardState() *DashboardState {
	return &DashboardState{reasonsSince: map[string]time.Time{}, attempts: map[string][]time.Time{}, passwordChecks: make(chan struct{}, maxPasswordChecks)}
}

// findModules takes what the dashboard shows of other modules, when all modules
// of the config are there.
func (s *DashboardService) findModules() {
	s.findModulesOnce.Do(func() {
		if s.core.Services == nil {
			return // tests of a part
		}
		// Two of a kind are refused with their config.
		if m, ok, _ := modules.Find[monitoring.Monitoring](s.core.Services()); ok {
			// A nil *T in an interface is not nil, so each is looked at.
			if n := m.Numbers(); n != nil {
				s.monitor = n
			}
			if r := m.Requests(); r != nil {
				s.requestRing = r
			}
		}
		s.RuleRepositories, _, _ = modules.Find[ruleset.RuleRepositories](s.core.Services())
		s.bots, _, _ = modules.Find[bots.Bots](s.core.Services())
		s.geo, _, _ = modules.Find[geo.Geo](s.core.Services())
	})
}

func (s *DashboardService) lookUpGeo(ip netip.Addr) events.Geo {
	s.findModules()
	g := modules.UnknownGeo
	if s.geo != nil {
		g = s.geo.Lookup(ip)
	}
	return events.Geo{Country: g.Country, ASN: g.ASN, ASOrg: g.ASOrg, NetClass: g.NetClass}
}

func (s *DashboardService) now() time.Time {
	if s.testClock != nil {
		return s.testClock().UTC()
	}
	return time.Now().UTC()
}

// Listener is what the settings of this config say, also while the dashboard is off.
func (s *DashboardService) Listener() dashboard.Listener { return ListenerOf(s.settings) }

func (s *DashboardService) Start() {
	listener := s.listener
	if listener == nil {
		return
	}
	dashboard.WarnExposed(s.log, s.Listener())
	listener.server = &http.Server{Addr: s.listenAddress, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		err := listener.server.Serve(listener.bound)
		select {
		case <-s.stopping:
			return
		default:
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Error("listener stopped (request handling is not affected)", "listener", "dashboard", "addr", s.listenAddress, "err", err)
		}
	}()
}

// EndCalls waits for the calls that run, until ctx ends. The live streams end at once.
func (s *DashboardService) EndCalls(ctx context.Context) {
	s.endStreams()
	if listener := s.listener; listener != nil && listener.server != nil {
		_ = listener.server.Shutdown(ctx)
	}
}

// Stop ends the listener. Calls on their way get their answer; the live streams
// end, and the browser opens them again.
func (s *DashboardService) Stop() {
	s.endStreams()
	if listener := s.listener; listener != nil && listener.server != nil {
		modules.StopServer(listener.bound, listener.server)
	}
}

func (s *DashboardService) endStreams() { s.stopOnce.Do(func() { close(s.stopping) }) }

// Discard gives back the address of a config that was refused before Start. After
// Start it does nothing.
func (s *DashboardService) Discard() {
	if listener := s.listener; listener != nil && listener.server == nil {
		_ = listener.bound.Close()
	}
}

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*DashboardState) Destruct() error { return nil }

var (
	_ modules.SchildService = (*DashboardService)(nil)
	_ dashboard.Pages       = (*DashboardService)(nil)
	_ dashboard.HasListener = (*DashboardService)(nil)
	_ modules.AnswersCalls  = (*DashboardService)(nil)
)
