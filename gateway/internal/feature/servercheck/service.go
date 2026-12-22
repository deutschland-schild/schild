package servercheck

import (
	"context"
	"os"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/lib/buildinfo"
)

// Service is the server check in one config, with its loop and its listener.
// Without host_check in schild.yaml it has no server and starts nothing.
type Service struct {
	*Gateway
	core modules.Core

	mu   sync.Mutex // around stop
	stop []func()   // ends what Start started
}

// NewService returns the server check of a config. A failure never refuses the
// config: request handling and the baseline protection do not depend on it, the
// Server section just stays empty.
func NewService(ctx context.Context, core modules.Core, u *Usage) *Service {
	cfg := core.Config()
	o := Options{DB: core.Store.DB(), Config: func() *config.Site { return cfg }, DataDir: core.DataDir, Log: core.Log, Usage: u}
	g, err := New(ctx, o)
	if err != nil {
		core.Log.Error(notAvailable, "err", err)
		off := *cfg
		off.HostCheck = nil
		o.Config = func() *config.Site { return &off }
		g = newGateway(o)
	}
	g.InProcess = os.Getenv("SCHILD_HOST_CHECK_INPROCESS") == "1"
	g.TriggerFile = os.Getenv("SCHILD_HOST_CHECK_TRIGGER")
	g.CheckVersion = buildinfo.Version
	return &Service{Gateway: g, core: core}
}

const notAvailable = "server check not available (request handling is not affected)"

// Start takes over the agents of schild.yaml, reads the reports of this server
// and opens the agent listener.
func (s *Service) Start() {
	if !s.Enabled() {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	synced := s.SyncConfig(ctx)
	if synced != nil {
		s.core.Log.Error(notAvailable, "err", synced)
	}
	if err := s.ScanLocal(ctx); err != nil {
		s.core.Log.Warn("local host reports not read", "dir", s.cfg().HostCheck.ReportDir, "err", err)
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		s.Loop(ctx)
	}()
	s.stop = append(s.stop, func() {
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
func (s *Service) startListener() {
	log := s.core.Log
	if !s.AgentsEnabled() || s.core.Listen == nil {
		return
	}
	srv, err := s.Server()
	if err != nil {
		log.Error("agent listener not started (request handling is not affected)", "err", err)
		return
	}
	log.Info("agent listener running", "listen", srv.Addr, "pin", s.Pin())
	failed := func(err error) {
		log.Error("agent listener stopped (request handling is not affected)", "listen", srv.Addr, "err", err)
	}
	ln, err := s.core.Listen(srv.Addr)
	if err != nil {
		failed(err)
		return
	}
	ln = &limitListener{ln, s.conns}
	stopped := make(chan struct{})
	s.stop = append(s.stop, func() {
		// The port is free at once. Reports on their way get their answer.
		close(stopped)
		_ = ln.Close()
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), stopWait)
			defer cancel()
			_ = srv.Shutdown(ctx)
			_ = srv.Close()
		}()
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

// stopWait is how long reports on their way may take after Stop.
const stopWait = 10 * time.Second

// Stop closes the listener and ends the loop.
func (s *Service) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, stop := range s.stop {
		stop()
	}
	s.stop = nil
}

var _ modules.Running = (*Service)(nil)
