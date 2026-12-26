package caddymodule

import (
	"context"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyevents"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/internal/admission/connlimit"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/internal/hardened_servers"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/internal/reload_socket"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_of_config"
)

func init() {
	caddy.RegisterModule(ConnWrapper{})
	caddy.RegisterModule(RequestSeen{})
}

// ConnWrapper is the Caddy module caddy.listeners.schild_conns: the limits of open
// connections and the socket that stays open over a reload. The core puts it into every
// server of a config.
type ConnWrapper struct {
	// Proxied: the server reads the proxy protocol, so the address of a connection
	// at this point is the proxy's, never the client's.
	Proxied bool `json:"proxied,omitempty"`

	ka      net.KeepAliveConfig
	fresh   *atomic.Int64
	gateway *gateway_of_config.Gateway // nil: no limit
}

// afterActive, set by a test, runs where net/http has read a request and has
// not yet looked whether its server stops.
var afterActive func()

// CaddyModule gives the wrapper a name below caddy.listeners, where Caddy looks for it.
func (ConnWrapper) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "caddy.listeners." + hardened_servers.ConnectionLimitsWrapper, New: func() caddy.Module { return new(ConnWrapper) }}
}

// Provision hooks the state of connections into the server: only the server knows
// which of them run a request.
func (w *ConnWrapper) Provision(ctx caddy.Context) (err error) {
	w.fresh = new(atomic.Int64)
	if w.gateway, err = gateway_of_config.IfConfigured(ctx); err != nil {
		return err
	}
	if srv, ok := ctx.Value(caddyhttp.ServerCtxKey).(*caddyhttp.Server); ok {
		// As Caddy sets it on the sockets it opens.
		w.ka = net.KeepAliveConfig{Enable: srv.KeepAliveInterval >= 0, Interval: time.Duration(srv.KeepAliveInterval),
			Idle: time.Duration(srv.KeepAliveIdle), Count: srv.KeepAliveCount}
		var counted sync.Map // connections in fresh
		srv.RegisterConnState(func(c net.Conn, s http.ConnState) {
			if s == http.StateNew {
				w.fresh.Add(1)
				counted.Store(c, struct{}{})
			} else if _, was := counted.LoadAndDelete(c); was {
				w.fresh.Add(-1)
			}
			if s == http.StateActive && afterActive != nil {
				afterActive()
			}
			connlimit.Track(c, s)
		})
		srv.RegisterConnContext(connlimit.WithConn)
		srv.RegisterConnContext(limitStreams())
		ev, err := ctx.App("events")
		if err != nil {
			return err
		}
		// Every wrapper of a config does it, the first call does the work.
		return ev.(*caddyevents.App).On("started", onStarted{})
	}
	return nil
}

// limitStreams sets the HTTP/2 streams per connection of a server (ADR-0003). Caddy
// builds its http.Server after Provision and has no option for it, so the first
// connection sets it, before the server reads it for that connection. Every
// accept loop of the server passes the Once, so no connection reads it earlier.
func limitStreams() func(context.Context, net.Conn) context.Context {
	var once sync.Once
	return func(ctx context.Context, _ net.Conn) context.Context {
		once.Do(func() {
			hs, ok := ctx.Value(http.ServerContextKey).(*http.Server)
			if !ok {
				return
			}
			if hs.HTTP2 == nil {
				hs.HTTP2 = &http.HTTP2Config{}
			}
			if hs.HTTP2.MaxConcurrentStreams == 0 {
				hs.HTTP2.MaxConcurrentStreams = bodylimit.H2MaxStreams
			}
		})
		return ctx
	}
}

// WrapListener puts the limits of connections (ADR-0003) in front of the listener of a
// server.
func (w *ConnWrapper) WrapListener(ln net.Listener) net.Listener {
	ln = reload_socket.KeepSocket(ln, w.ka, w.fresh)
	if w.gateway != nil {
		return &startListener{Listener: ln, gateway: w.gateway, proxied: w.Proxied, closed: make(chan struct{})}
	}
	return ln
}

// startListener takes connections once the gateway has started, and hands
// them to its limiter. Until then they wait in the queue of the kernel.
type startListener struct {
	net.Listener
	gateway *gateway_of_config.Gateway
	proxied bool

	closeOnce sync.Once
	closed    chan struct{}
}

// Accept waits for the start of the gateway, then takes connections within its limits.
func (l *startListener) Accept() (net.Conn, error) {
	select {
	case <-l.gateway.Started:
	case <-l.closed:
		return nil, net.ErrClosed
	}
	service := serviceOf(l.gateway)
	if service == nil { // the start failed, Caddy ends this config
		return nil, net.ErrClosed
	}
	return service.Connections().Listen(l.Listener, l.proxied).Accept()
}

// Close also ends an Accept that still waits for the start.
func (l *startListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return l.Listener.Close()
}

// RequestSeen is the Caddy module http.handlers.schild_request_seen: it tells the
// limiter that a request reached the routes of its connection, so the connection
// may keep its place (ADR-0003).
type RequestSeen struct{}

// CaddyModule gives the handler a name below http.handlers, where Caddy looks for it.
func (RequestSeen) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers." + hot_path.RequestSeenHandler, New: func() caddy.Module { return new(RequestSeen) }}
}

// ServeHTTP notes the request and passes it on.
func (RequestSeen) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	connlimit.Served(r.Context())
	return next.ServeHTTP(w, r)
}

// onStarted runs reload_socket.TakeOver when the config that provisions it has started.
type onStarted struct{}

// Handle runs after the new config has started and before the old one stops.
func (onStarted) Handle(context.Context, caddy.Event) error {
	reload_socket.TakeOver()
	return nil
}

var (
	_ caddy.Provisioner           = (*ConnWrapper)(nil)
	_ caddy.ListenerWrapper       = (*ConnWrapper)(nil)
	_ caddyhttp.MiddlewareHandler = (*RequestSeen)(nil)
)
