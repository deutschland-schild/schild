package impl

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/lib/tlslisten"
)

// listener is the listener of this API (ADR-0009).
type listener struct {
	mu   sync.Mutex
	srv  *http.Server
	stop func()
}

// Start opens the listener when integration_api.enabled. It has its own
// address and never shares one with the websites, the dashboard or the agent
// API (the config check refuses that). Off loopback it serves TLS 1.3 with
// the certificate of integration_api.tls. A listener that does not start is
// logged and never stops the gateway.
func (s *Server) Start() {
	c := s.cfg()
	if !c.Enabled || s.core.Listen == nil {
		return
	}
	s.listener.mu.Lock()
	defer s.listener.mu.Unlock()
	addr := c.Listen
	fail := func(err error) {
		s.Log.Error("integration API listener not started (request handling is not affected)", "addr", addr, "err", err)
	}
	ln, err := s.core.Listen(addr)
	if err != nil {
		fail(err)
		return
	}
	scheme := "http"
	if !c.Loopback() {
		wrapped, err := tlslisten.Wrap(ln, c.TLS.CertFile, c.TLS.KeyFile)
		if err != nil {
			_ = ln.Close()
			fail(err)
			return
		}
		ln = wrapped
		scheme = "https"
	}
	srv := &http.Server{Addr: addr, Handler: s.Handler(addr), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10}
	stopped := make(chan struct{})
	s.listener.srv = srv
	s.listener.stop = func() {
		close(stopped)
		modules.StopServer(ln, srv)
	}
	go func() {
		err := srv.Serve(ln)
		select {
		case <-stopped:
			return
		default:
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.Log.Error("integration API listener stopped (request handling is not affected)", "addr", addr, "err", err)
		}
	}()
	s.Log.Info("integration API listening (portal keys from `schild portal add`)", "addr", addr, "openapi", scheme+"://"+addr+"/integration/v0/openapi.json")
}

// EndCalls waits for the calls that run (modules.AnswersCalls).
func (s *Server) EndCalls(ctx context.Context) {
	s.listener.mu.Lock()
	srv := s.listener.srv
	s.listener.mu.Unlock()
	if srv != nil {
		_ = srv.Shutdown(ctx)
	}
}

func (s *Server) Stop() {
	s.listener.mu.Lock()
	defer s.listener.mu.Unlock()
	if s.listener.stop != nil {
		s.listener.stop()
		s.listener.stop = nil
	}
}

var _ modules.AnswersCalls = (*Server)(nil)
