package impl

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/lib/tlslisten"
)

// listener is the listener of this API (ADR-0009).
type listener struct {
	mu   sync.Mutex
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
		ln, err = tlslisten.Wrap(ln, c.TLS.CertFile, c.TLS.KeyFile)
		if err != nil {
			fail(err)
			return
		}
		scheme = "https"
	}
	srv := &http.Server{Addr: addr, Handler: s.Handler(addr), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10}
	stopped := make(chan struct{})
	s.listener.stop = func() {
		// The port is free at once. Calls on their way get their answer.
		close(stopped)
		_ = ln.Close()
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), stopWait)
			defer cancel()
			_ = srv.Shutdown(ctx)
			_ = srv.Close()
		}()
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

// stopWait is how long calls on their way may take after Stop.
const stopWait = 10 * time.Second

// Stop closes the listener.
func (s *Server) Stop() {
	s.listener.mu.Lock()
	defer s.listener.mu.Unlock()
	if s.listener.stop != nil {
		s.listener.stop()
		s.listener.stop = nil
	}
}
