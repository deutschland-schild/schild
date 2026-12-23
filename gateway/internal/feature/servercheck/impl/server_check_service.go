package impl

import (
	"context"
	"os"
	"sync"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck"
	"github.com/deutschland-schild/schild/gateway/internal/lib/buildinfo"
)

// ServerCheckService is the server check in one config:
//
//   - NewServerCheckService creates the tables and the certificate of the agent listener
//   - Start reads the reports of this server, and opens the listener for agents
//   - Stop closes the listener and waits for a report on its way
//
// Without host_check in schild.yaml it knows no server and starts nothing. What must not
// begin anew with a reload lies in ServerCheckState.
type ServerCheckService struct {
	*HostInventory

	// dependencies
	core modules.SchildCore

	// state
	mu         sync.Mutex // around endStarted
	endStarted []func()   // ends what Start started
}

// NewServerCheckService never refuses the config: request handling and the baseline
// protection do not depend on the server check. After a failure the Server section just
// stays empty.
func NewServerCheckService(ctx context.Context, core modules.SchildCore, u *ServerCheckState) *ServerCheckService {
	cfg := core.Config()
	o := hostInventoryOptions{DB: core.Store.DB(), Config: func() *config.Site { return cfg }, DataDir: core.DataDir, Log: core.Log, State: u}
	g, err := openHostInventory(ctx, o)
	if err != nil {
		core.Log.Error(notAvailable, "err", err)
		off := *cfg
		off.HostCheck = nil
		o.Config = func() *config.Site { return &off }
		g = newHostInventory(o)
	}
	g.checkInProcess = os.Getenv("SCHILD_HOST_CHECK_INPROCESS") == "1"
	g.checkTriggerFile = os.Getenv("SCHILD_HOST_CHECK_TRIGGER")
	g.checkVersion = buildinfo.Version
	return &ServerCheckService{HostInventory: g, core: core}
}

const notAvailable = "server check not available (request handling is not affected)"

// Start takes over the agents of schild.yaml, reads the reports of this server
// and opens the agent listener.
func (s *ServerCheckService) Start() {
	if !s.Enabled() {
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
		s.core.Log.Warn("local host reports not read", "dir", s.cfg().HostCheck.ReportDir, "err", err)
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
	// Without the agents of schild.yaml a key revoked there could still report.
	if synced == nil {
		s.startListener()
	}
}

// startListener opens the agent TLS listener (host_check.agents). Its errors are
// logged, never fatal: agents must not affect request handling.
func (s *ServerCheckService) startListener() {
	log := s.core.Log
	if !s.agentsEnabled() || s.core.Listen == nil {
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
	ln, err := s.core.Listen(srv.Addr)
	if err != nil {
		failed(err)
		return
	}
	ln = &cappedListener{ln, s.connections}
	stopped := make(chan struct{})
	s.endStarted = append(s.endStarted, func() {
		close(stopped)
		modules.StopServer(ln, srv)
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
	_ modules.SchildService   = (*ServerCheckService)(nil)
	_ servercheck.HostReports = (*ServerCheckService)(nil)
	_ cluster.HasSharedValues = (*ServerCheckService)(nil)
	_ dashboard.HasRoutes     = (*ServerCheckService)(nil)
	_ servercheck.HasServers  = (*ServerCheckService)(nil)
)
