package impl

import (
	"context"
	"os"
	"sync"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/for_cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/for_dashboard_api"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/for_monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/lib/buildinfo"
	"github.com/deutschland-schild/schild/gateway/internal/lib/own_listener"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// ServerCheckService is the server check in one config:
//
//   - Load creates the tables and the certificate of the agent listener
//   - Start reads the reports of this server, and opens the listener for agents
//   - Stop closes the listener and waits for a report on its way
//
// After a failure in Load it knows no server and starts nothing. What must not
// begin anew with a reload lies in ServerCheckState.
type ServerCheckService struct {
	*HostInventory

	// dependencies
	core modules.SchildCore
	// group is of Connect, nil without a group.
	group cluster.Group

	// state
	mu         sync.Mutex // around endStarted
	endStarted []func()   // ends what Start started
}

func NewServerCheckService(settings config.ServerCheckConfig, core modules.SchildCore, u *ServerCheckState) *ServerCheckService {
	g := newHostInventory(hostInventoryOptions{Settings: settings, Site: core.Config(), DataDir: core.DataDir, Log: core.Log, State: u})
	g.checkInProcess = os.Getenv("SCHILD_HOST_CHECK_INPROCESS") == "1"
	g.checkTriggerFile = os.Getenv("SCHILD_HOST_CHECK_TRIGGER")
	g.checkVersion = buildinfo.Version
	return &ServerCheckService{HostInventory: g, core: core}
}

const notAvailable = "server check not available (request handling is not affected)"

func (s *ServerCheckService) Connect(others modules.Others) error {
	with, err := modules.FindOrAbsent(others, cluster.Alone)
	if err != nil {
		return err
	}
	s.group = with.Group()
	found, err := modules.FindRequired[storage.Storage](others)
	if err != nil {
		return err
	}
	s.db = found.Database().DB()
	return nil
}

// Load never refuses the config: request handling and the baseline protection do not
// depend on the server check. After a failure the Server section just stays empty.
func (s *ServerCheckService) Load(ctx context.Context) error {
	if err := s.open(ctx); err != nil {
		s.core.Log.Error(notAvailable, "err", err)
		s.failed = true
	}
	return nil
}

// GroupExchanges bring the newest report of each gateway to the others.
func (s *ServerCheckService) GroupExchanges() []cluster.GroupExchange {
	return []cluster.GroupExchange{for_cluster.NewHostReportExchange(s, s.core.Log).GroupExchange()}
}

// SharedValues are the accepted findings of all gateways.
func (s *ServerCheckService) SharedValues() []cluster.SharedValue {
	return []cluster.SharedValue{for_cluster.SharedAcceptedFindings(s, func() cluster.Group { return s.group })}
}

// OperatingSystemSource is the system of this server as its newest report names it.
func (s *ServerCheckService) OperatingSystemSource() monitoring.OperatingSystemSource {
	return for_monitoring.NewOperatingSystemOfReport(s)
}

// DashboardEndpoints are the operations of the Server section.
func (s *ServerCheckService) DashboardEndpoints() []dashboard.Endpoint {
	return for_dashboard_api.Endpoints(s, s.core.Audit, s.core.Log)
}

// ServersSummary is the server card on the overview of the dashboard, nil for none.
func (s *ServerCheckService) ServersSummary(ctx context.Context) *servercheck.ServersSummary {
	if !s.Available() {
		return nil
	}
	sum, reported, err := s.overviewSummary(ctx)
	if err != nil {
		ratelog.Warn(s.core.Log, "server card", "err", err)
		return nil
	}
	// Until the check is set up on the host there is nothing to sum up.
	if !reported && sum.Silent == 0 && (sum.PendingAgents == nil || *sum.PendingAgents == 0) {
		return nil
	}
	return sum
}

func (*ServerCheckService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*ServerCheckService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

// Start takes over the agents of the config, reads the reports of this server
// and opens the agent listener.
func (s *ServerCheckService) Start() {
	if !s.Available() {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	synced := s.takeOverAgentsOfConfig(ctx)
	if synced != nil {
		s.core.Log.Error(notAvailable, "err", synced)
	}
	if err := s.ImportLocalReports(ctx); err != nil {
		s.core.Log.Warn("local host reports not read", "dir", s.settings.ReportDir, "err", err)
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		s.importEveryMinute(ctx)
	}()
	s.endStarted = append(s.endStarted, func() {
		cancel()
		<-ended
	})
	// Without the agents of the config a key revoked there could still report.
	if synced == nil {
		s.startListener()
	}
}

// startListener opens the agent TLS listener (AgentsConfig). Its errors are
// logged, never fatal: agents must not affect request handling.
func (s *ServerCheckService) startListener() {
	log := s.core.Log
	if !s.agentsEnabled() || s.core.NoListeners {
		return
	}
	srv, err := s.NewAgentServer()
	if err != nil {
		log.Error("agent listener not started (request handling is not affected)", "err", err)
		return
	}
	log.Info("agent listener running", "listen", srv.Addr, "pin", s.pin())
	failed := func(err error) {
		log.Error("agent listener stopped (request handling is not affected)", "listen", srv.Addr, "err", err)
	}
	ln, err := own_listener.Listen(srv.Addr)
	if err != nil {
		failed(err)
		return
	}
	ln = &cappedListener{ln, s.connections}
	stopped := make(chan struct{})
	s.endStarted = append(s.endStarted, func() {
		close(stopped)
		own_listener.StopServer(ln, srv)
	})
	go func() {
		defer func() {
			// Nothing in the agent listener may take the site down.
			if p := recover(); p != nil {
				log.Error("agent listener crashed (request handling is not affected)", "panic", p)
			}
		}()
		err := srv.ServeTLS(ln, "", "")
		select {
		case <-stopped:
		default:
			failed(err)
		}
	}()
}

// Stop closes the listener and ends the loop.
func (s *ServerCheckService) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, stop := range s.endStarted {
		stop()
	}
	s.endStarted = nil
}

var (
	_ modules.SchildService                = (*ServerCheckService)(nil)
	_ modules.LoadsStoredState             = (*ServerCheckService)(nil)
	_ modules.ConnectsToOthers             = (*ServerCheckService)(nil)
	_ servercheck.HostReports              = (*ServerCheckService)(nil)
	_ cluster.HasGroupExchanges            = (*ServerCheckService)(nil)
	_ cluster.HasSharedValues              = (*ServerCheckService)(nil)
	_ monitoring.ProvidesOperatingSystem   = (*ServerCheckService)(nil)
	_ dashboard.ProvidesDashboardEndpoints = (*ServerCheckService)(nil)
	_ servercheck.CheckedHosts             = (*ServerCheckService)(nil)
	_ servercheck.HasServers               = (*ServerCheckService)(nil)
)
