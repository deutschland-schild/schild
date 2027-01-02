package caddymodule

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/internal/recheck"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/internal/request_path"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_of_config"
	"github.com/deutschland-schild/schild/gateway/internal/lib/blockpage"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

func init() { caddy.RegisterModule(new(Handler)) }

// startWait bounds how long a request waits for the start of the gateway.
var startWait = 10 * time.Second

// gateOf is the gate of a request, nil when the gateway g does not start.
func gateOf(ctx context.Context, g *gateway_of_config.Gateway) *request_path.Gate {
	select {
	case <-g.Started: // always, but for the first moments of the process
	default:
		ctx, cancel := context.WithTimeout(ctx, startWait)
		defer cancel()
		select {
		case <-g.Started:
		case <-ctx.Done():
			return nil
		}
	}
	if service := serviceOf(g); service != nil {
		return service.Gate()
	}
	return nil
}

// Handler is the Caddy module http.handlers.schild.
type Handler struct {
	// Website is the website of the site block this handler is in (FEAT-04): the
	// `name` of the directive, or the one caddy_config.BindWebsites writes here when
	// schild loads a Caddyfile. Empty in a site block without a host and a name, in a
	// named route when no website has a name, and in proxy mode: then the gate reads the
	// website from the Host. In a Caddy of the operator only the `name` stands here, and
	// everything without one is the website "default".
	Website string `json:"website,omitempty"`

	// Label is the display name of the website (websites.CheckLabel), from `label` of the
	// directive. Only the dashboard shows it; nothing is decided by it.
	Label string `json:"label,omitempty"`

	// WAF are the modes of the rule repositories on this website, from `waf` of the
	// directive. The module schild.waf reads them for the whole website
	// (WebsitesOfConfig.SchildBlocks): a handler that names none is no exception.
	WAF rules.WebsiteEnforcementModes `json:"waf,omitzero"`

	gateway *gateway_of_config.Gateway
	// countsFor is the website of the site block, when Website is empty and the gateway found
	// it (CountFor). At a reload that can be after the first request.
	countsFor atomic.Pointer[string]
}

// WebsiteOfSite is the website of the site block this handler is in, "" when nobody named one.
func (h *Handler) WebsiteOfSite() string {
	if id := h.countsFor.Load(); id != nil {
		return *id
	}
	return h.Website
}

// LabelOfSite is the label written in the directive, "" without one.
func (h *Handler) LabelOfSite() string { return h.Label }

// CountFor names the website of a handler in handle_errors (caddy_config.WebsitesOfOwnSites).
func (h *Handler) CountFor(website string) { h.countsFor.Store(&website) }

// SiteBlock returns the per-site settings in `schild { ... }` as JSON for
// WebsitesOfConfig.SchildBlocks, or nil when none are set.
func (h *Handler) SiteBlock() json.RawMessage {
	if h.WAF.IsZero() {
		return nil
	}
	raw, _ := json.Marshal(struct {
		WAF rules.WebsiteEnforcementModes `json:"waf"`
	}{WAF: h.WAF})
	return raw
}

// CaddyModule gives the handler a name below http.handlers, where Caddy looks for it.
func (*Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.schild", New: func() caddy.Module { return new(Handler) }}
}

// Provision finds the gateway of the config. A config without one is
// refused: a handler without a gate would inspect no request.
func (h *Handler) Provision(ctx caddy.Context) (err error) {
	if h.gateway, err = gateway_of_config.ForSite(ctx); err != nil {
		return err
	}
	if h.Label != "" {
		if err := websites.CheckLabel(h.Label); err != nil {
			return fmt.Errorf("schild: %w", err)
		}
	}
	if h.Website != "" && h.gateway.OwnSites {
		if err := h.gateway.NameWebsite(h.Website); err != nil {
			return fmt.Errorf("schild: %w", err)
		}
	}
	return nil
}

// ServeHTTP lets the gate check the request. A panic anywhere below
// (gate or later handlers) answers this one request with 503 and never stops
// the server (ADR-0014); http.ErrAbortHandler keeps its meaning.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) (err error) {
	if m, _ := caddyhttp.GetVar(r.Context(), passedVar).(*passMark); m != nil && m.matches(r) {
		// schild already inspected and passed this very request, as it
		// looks now, earlier in the chain (typically the site's schild, now
		// handle_errors' schild after a later handler failed). One request,
		// one evaluation and one event; the decision stands.
		return next.ServeHTTP(w, r)
	}
	g := gateOf(r.Context(), h.gateway)
	website := h.WebsiteOfSite() // after the gate is there: Caddy starts its apps in any order
	if g == nil {
		// Fail closed: no gate, no answer from the application.
		blockpage.Write(w, r, http.StatusServiceUnavailable, decisions.Incident{}, time.Now())
		return nil
	}
	// What the gate inspects: Caddy runs handle_errors with the original
	// method and URI, which may differ from what a route rewrote before the
	// site's schild. The marker only
	// skips a second evaluation of the same method and URI.
	mark := markOf(r)
	// One re-check state per request, shared by every schild evaluation of
	// it, so a request schild inspects twice counts once (FEAT-11, FEAT-13 amendment).
	st, _ := caddyhttp.GetVar(r.Context(), recheckVar).(*recheck.Recheck)
	if st == nil {
		st = recheck.NewRecheck()
		caddyhttp.SetVar(r.Context(), recheckVar, st)
	}
	tw := &trackWriter{ResponseWriter: w}
	defer func() {
		rec := recover()
		if rec == nil {
			return
		}
		if rec == http.ErrAbortHandler { //nolint:errorlint // sentinel compared as net/http does
			panic(rec)
		}
		if g.Log != nil {
			ratelog.Error(g.Log, "schild handler panic recovered, answered 503", "panic", fmt.Sprint(rec), "path", r.URL.Path)
		}
		if g.Metrics != nil {
			g.Metrics.HardLimits.WithLabelValues("panic").Inc()
		}
		g.RecordPanic(r, website)
		if tw.wrote {
			// The response has started: abort it rather than corrupt it.
			panic(http.ErrAbortHandler)
		}
		blockpage.Write(tw.ResponseWriter, r, http.StatusServiceUnavailable, decisions.Incident{}, time.Now())
		err = nil
	}()
	var nextErr error
	g.ServeRouted(tw, r, http.HandlerFunc(func(w2 http.ResponseWriter, r2 *http.Request) {
		caddyhttp.SetVar(r2.Context(), passedVar, mark)
		e := next.ServeHTTP(w2, r2)
		if e == nil {
			return
		}
		status := http.StatusInternalServerError
		var he caddyhttp.HandlerError
		if errors.As(e, &he) && he.StatusCode != 0 {
			status = he.StatusCode
		}
		if status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout {
			// The proxy got no (timely) answer from the app (FEAT-11).
			request_path.NoteUpstream(w2, status)
		}
		// Caddy writes the error (handle_errors); the gate
		// records the status it will get.
		request_path.NoteStatus(w2, status)
		st.MayFollow()
		nextErr = e
	}), st, website)
	return nextErr
}

// recheckVar is the Caddy request variable holding the request's
// *recheck.Recheck (unexported to configs as passedVar).
const recheckVar = "schild.recheck"

// passedVar is the Caddy request variable that marks a request schild has
// inspected and passed.
// Its value has an unexported type, so no config (vars, map) can forge it;
// vars and map only ever store strings or other plain values. Since fix
// round 3 the mark carries what was inspected (method, request URI, path
// and query, host, remote address): a later schild skips only when the
// request still looks the same, else it inspects again.
const passedVar = "schild.passed"

type passMark struct {
	method, requestURI, uri, host, remote string
}

func markOf(r *http.Request) *passMark {
	return &passMark{method: r.Method, requestURI: r.RequestURI, uri: r.URL.RequestURI(), host: r.Host, remote: r.RemoteAddr}
}

// matches reports whether r has the method and URI schild inspected.
// r.URL.RequestURI() covers path and query (the WAF reads RawQuery),
// RequestURI the raw form Coraza gets.
func (m *passMark) matches(r *http.Request) bool {
	return m.method == r.Method && m.requestURI == r.RequestURI && m.uri == r.URL.RequestURI() && m.host == r.Host && m.remote == r.RemoteAddr
}

// trackWriter remembers whether the response has started, so that a
// recovered panic only writes a 503 when nothing was sent yet.
type trackWriter struct {
	http.ResponseWriter
	wrote bool
}

func (t *trackWriter) WriteHeader(code int) {
	if code >= 200 || code == http.StatusSwitchingProtocols {
		t.wrote = true
	}
	t.ResponseWriter.WriteHeader(code)
}

func (t *trackWriter) Write(b []byte) (int, error) {
	t.wrote = true
	return t.ResponseWriter.Write(b)
}

func (t *trackWriter) Flush() {
	t.wrote = true
	_ = http.NewResponseController(t.ResponseWriter).Flush()
}

func (t *trackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	t.wrote = true
	return http.NewResponseController(t.ResponseWriter).Hijack()
}

func (t *trackWriter) Unwrap() http.ResponseWriter { return t.ResponseWriter }

var (
	_ caddy.Provisioner             = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler   = (*Handler)(nil)
	_ gateway_of_config.SiteHandler = (*Handler)(nil)
	_ http.Flusher                  = (*trackWriter)(nil)
	_ http.Hijacker                 = (*trackWriter)(nil)
)
