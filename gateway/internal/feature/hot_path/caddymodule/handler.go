package caddymodule

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_of_config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/recheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/request_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/blockpage"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

func init() { caddy.RegisterModule(Handler{}) }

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
	// WriteErrors makes the handler write errors of the next handler itself
	// (plain text) instead of returning them to Caddy. Proxy mode sets it so
	// the gate records the real upstream status; in ingress mode errors go
	// back to Caddy so that handle_errors works as in stock Caddy.
	WriteErrors bool `json:"write_errors,omitempty"`

	// Website is the website of the site block this handler is in (FEAT-04): the
	// `name` of the directive, or the one caddy_config.BindWebsites writes here when
	// schild loads a Caddyfile. Empty in a site block without a host and a name, in a
	// named route when no website has a name, and in proxy mode: then the gate reads the
	// website from the Host.
	Website string `json:"website,omitempty"`

	// Rules are the states of the rule repositories on this website, from `rules` of the
	// directive. The core reads them for the whole website (WebsitesOfConfig.Rules): a
	// handler that names none is no exception.
	Rules rules.WebsiteStates `json:"rules,omitzero"`

	// Config is the schild.yaml of an external Caddy built with
	// gateway/caddyplugin, from the `config` option of the directive:
	//
	//	schild {
	//	    config /etc/schild/schild.yaml
	//	}
	//
	// Empty: the plugin uses $SCHILD_CONFIG, else /etc/schild/schild.yaml.
	// The standalone `schild` binary ignores it (its configuration is the
	// schild.yaml `schild run` loaded, and its ingress check refuses the
	// option).
	Config string `json:"config,omitempty"`

	gateway *gateway_of_config.Gateway
}

// CaddyModule gives the handler a name below http.handlers, where Caddy looks for it.
func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.schild", New: func() caddy.Module { return new(Handler) }}
}

// Provision finds the gateway of the config. A config without one is
// refused: a handler without a gate would inspect no request.
func (h *Handler) Provision(ctx caddy.Context) (err error) {
	if h.gateway, err = gateway_of_config.ForSite(ctx, h.Config); err != nil {
		return err
	}
	if h.Website != "" && h.gateway.OwnSites {
		return fmt.Errorf("schild: the website %q: `name` is for a Caddyfile that schild loads (ingress.caddyfile). In a Caddy built with gateway/caddyplugin all sites are one website", h.Website)
	}
	if !h.Rules.IsZero() && h.gateway.OwnSites {
		return errors.New("schild: `rules` in a site block is for a Caddyfile that schild loads (ingress.caddyfile). In a Caddy built with gateway/caddyplugin all sites are one website: set the rules in the global option")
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
	if g == nil {
		// Fail closed: no gate, no answer from the application.
		blockpage.Write(w, r, http.StatusServiceUnavailable, "", time.Now())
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
		g.RecordPanic(r, h.Website)
		if tw.wrote {
			// The response has started: abort it rather than corrupt it.
			panic(http.ErrAbortHandler)
		}
		blockpage.Write(tw.ResponseWriter, r, http.StatusServiceUnavailable, "", time.Now())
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
		} else if h.WriteErrors {
			status = http.StatusBadGateway
		}
		if status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout {
			// The proxy got no (timely) answer from the app (FEAT-11).
			request_path.NoteUpstream(w2, status)
		}
		if h.WriteErrors {
			// Write the upstream error ourselves so that the gate records
			// the real status (Caddy would write it after we return).
			w2.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w2.WriteHeader(status)
			_, _ = io.WriteString(w2, http.StatusText(status)+"\n")
			return
		}
		// Ingress mode: Caddy writes the error (handle_errors); the gate
		// records the status it will get.
		request_path.NoteStatus(w2, status)
		st.MayFollow()
		nextErr = e
	}), st, h.Website)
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
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
	_ http.Flusher                = (*trackWriter)(nil)
	_ http.Hijacker               = (*trackWriter)(nil)
)
