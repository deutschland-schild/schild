package app

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/integrationapi"
	"github.com/deutschland-schild/schild/gateway/internal/portalkeys"
)

// integrationListener is the listener of the integration API (MVP-35).
type integrationListener struct {
	mu  sync.Mutex
	srv *http.Server
}

// newIntegrationAPI returns the integration API. It reads through the same
// stores as the dashboard, with the website of the session in every query,
// and writes rule exceptions as the portal key.
func (a *App) newIntegrationAPI() *integrationapi.Server {
	return &integrationapi.Server{St: a.Store, Keys: portalkeys.New(a.Store), Monitor: a.Monitor, Sites: a.Sites, Config: a.Config, Audit: a.Audit, Log: a.log,
		Website: a.Dashboard.WebsiteDetail,
		Exceptions: &integrationapi.ExceptionDeps{List: a.portalExceptions,
			Create: func(ctx context.Context, req contractapi.ExceptionRequest, keyID, label string) (contractapi.RuleException, error) {
				return a.createRuleExceptionBy(ctx, req, contractapi.SetByIntegration, keyID, label)
			},
			Remove: a.removePortalException}}
}

// startIntegrationAPI opens the listener when integration_api.enabled. It
// has its own address and never shares one with the websites, the dashboard
// or the agent API (the config check refuses that). Off loopback it serves
// TLS 1.3 with the certificate of integration_api.tls. A listener that does
// not start is logged and never stops the gateway.
func (a *App) startIntegrationAPI() {
	c := a.Config().IntegrationAPI
	if !c.Enabled {
		return
	}
	a.integration.mu.Lock()
	defer a.integration.mu.Unlock()
	addr := c.Listen
	fail := func(err error) {
		a.log.Error("integration API listener not started (request handling is not affected)", "addr", addr, "err", err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fail(err)
		return
	}
	scheme := "http"
	if !c.Loopback() {
		cert, err := tls.LoadX509KeyPair(c.TLS.CertFile, c.TLS.KeyFile)
		if err != nil {
			_ = ln.Close()
			fail(err)
			return
		}
		ln = tls.NewListener(ln, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}})
		scheme = "https"
	}
	srv := &http.Server{Addr: addr, Handler: a.IntegrationAPI.Handler(addr), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10}
	a.integration.srv = srv
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			a.log.Error("integration API listener stopped (request handling is not affected)", "addr", addr, "err", err)
		}
	}()
	a.log.Info("integration API listening (portal keys from `schild portal add`)", "addr", addr, "openapi", scheme+"://"+addr+"/integration/v0/openapi.json")
}

func (a *App) stopIntegrationAPI() {
	a.integration.mu.Lock()
	defer a.integration.mu.Unlock()
	if a.integration.srv != nil {
		_ = a.integration.srv.Close()
		a.integration.srv = nil
	}
}
