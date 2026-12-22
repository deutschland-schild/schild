package app

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/portal_api_keys"
)

// integrationListener is the listener of the integration API (ADR-0009).
type integrationListener struct {
	mu  sync.Mutex
	srv *http.Server
}

// newIntegrationAPI returns the integration API. It reads through the same
// stores as the dashboard, with the website of the session in every query,
// and writes rule exceptions, website own IPs, website manual blocks and
// access protection as the portal key.
func (a *App) newIntegrationAPI() *integrationapi.Server {
	return &integrationapi.Server{St: a.Store, Keys: portal_api_keys.New(a.Store), Monitor: a.Monitor, Sites: a.Sites, Config: a.Config, Audit: a.Audit, Log: a.log,
		Website: a.Dashboard.WebsiteDetail,
		Exceptions: &integrationapi.ExceptionDeps{List: a.portalExceptions,
			Create: func(ctx context.Context, req contractapi.ExceptionRequest, keyID, label string) (contractapi.RuleException, error) {
				return a.createRuleExceptionBy(ctx, req, contractapi.SetByIntegration, keyID, label)
			},
			Remove: a.removePortalException},
		Allowlist: &integrationapi.AllowlistDeps{
			List: func(ctx context.Context, website string) []integrationapi.AllowlistEntryRecord {
				list := a.portalAllowlistList(ctx, website)
				out := make([]integrationapi.AllowlistEntryRecord, 0, len(list))
				for _, e := range list {
					out = append(out, integrationapi.AllowlistEntryRecord{
						ID: e.ID, IP: e.IP, CIDR: e.CIDR, Host: e.Host, Label: e.Label,
						Level: e.Level, Expires: e.Expires, SetBy: e.SetBy, CreatedAt: e.CreatedAt,
					})
				}
				return out
			},
			Create: func(ctx context.Context, website, ip, cidr, host, label, expires, keyID, keyLabel, actor string) (integrationapi.AllowlistEntryRecord, error) {
				e, err := a.portalAllowlistAdd(ctx, website, ip, cidr, host, label, expires, keyID, keyLabel, actor)
				if err != nil {
					return integrationapi.AllowlistEntryRecord{}, err
				}
				return integrationapi.AllowlistEntryRecord{
					ID: e.ID, IP: e.IP, CIDR: e.CIDR, Host: e.Host, Label: e.Label,
					Level: e.Level, Expires: e.Expires, SetBy: e.SetBy, CreatedAt: e.CreatedAt,
				}, nil
			},
			Remove: a.portalAllowlistRemove,
			IsCap:  func(err error) bool { return errors.Is(err, errAllowlistCap) },
		},
		Blocks: &integrationapi.BlockDeps{
			List: func(ctx context.Context, website string) []integrationapi.WebsiteBlock {
				return integrationWebsiteBlocks(a.portalBlocksList(ctx, website))
			},
			Create: func(ctx context.Context, website, ip, cidr, reason string, dur time.Duration, keyID, keyLabel, actor string) (integrationapi.WebsiteBlock, error) {
				b, err := a.portalBlockCreate(ctx, website, ip, cidr, reason, dur, keyID, keyLabel, actor)
				return integrationWebsiteBlock(b), err
			},
			Remove:  a.portalBlockRemove,
			Release: a.portalBlockRelease,
			IsCap:   func(err error) bool { return errors.Is(err, errBlockCap) },
		},
		Access: &integrationapi.AccessDeps{
			Get: func(website string) (*integrationapi.AccessEntry, *integrationapi.AccessMaintenance) {
				return integrationAccessEntry(a.AccessEntry(website)), integrationAccessMaintenance(a.MaintenanceOf(website))
			},
			SetAccess: func(ctx context.Context, website string, p access.Protection, password *string, removePassword bool, user string) (*integrationapi.AccessEntry, error) {
				e, err := a.SetAccess(ctx, website, AccessChange{
					Protection:     p,
					Password:       password,
					RemovePassword: removePassword,
					Actor:          contractapi.SetByIntegration,
					User:           user,
				})
				return integrationAccessEntry(e), err
			},
			RemoveAccess: func(ctx context.Context, website, user string) (bool, error) {
				return a.RemoveAccess(ctx, website, contractapi.SetByIntegration, user)
			},
			SetMaintenance: func(ctx context.Context, website string, on bool, message, user string) (*integrationapi.AccessMaintenance, error) {
				m, err := a.SetMaintenance(ctx, website, on, message, contractapi.SetByIntegration, user)
				return integrationAccessMaintenance(m), err
			},
		},
	}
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
		ln, err = wrapTLSListener(ln, c.TLS.CertFile, c.TLS.KeyFile)
		if err != nil {
			fail(err)
			return
		}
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

// wrapTLSListener loads a certificate/key pair once at startup and wraps ln
// with TLS 1.3 (Go's default TLS 1.3 cipher suites and curves). Closes ln on
// error. Shared by the integration API and dashboard listeners (ADR-0009, ADR-0007).
func wrapTLSListener(ln net.Listener, certFile, keyFile string) (net.Listener, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	return tls.NewListener(ln, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}), nil
}
