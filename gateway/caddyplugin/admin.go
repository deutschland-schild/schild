package caddyplugin

import (
	"context"
	"errors"
	"net"
	"net/http"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
)

func init() {
	caddy.RegisterModule(adminAPI{})
}

// adminAPI adds the route of the host commands (`schild lock`, `schild
// dashboard reset-password`, ...) to Caddy's admin API.
//
// Caddy serves that API without a password, on a network port (default
// localhost:2019) or on a unix socket. Every program on the host can connect
// to the port, so there the route answers 403. The socket is a file: its
// permissions say who can open it.
type adminAPI struct{}

// CaddyModule gives it a name below admin.api, where Caddy looks for more routes.
func (adminAPI) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "admin.api.schild", New: func() caddy.Module { return new(adminAPI) }}
}

// Routes is the one route the host commands call.
func (adminAPI) Routes() []caddy.AdminRoute {
	return []caddy.AdminRoute{{Pattern: host_commands.Route, Handler: caddy.AdminHandlerFunc(serveControl)}}
}

func serveControl(w http.ResponseWriter, r *http.Request) error {
	if local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr); local == nil || local.Network() != "unix" {
		return caddy.APIError{HTTPStatus: http.StatusForbidden, Err: errors.New("the host commands of schild need the admin API on a unix socket")}
	}
	if r.Method != http.MethodPost {
		return caddy.APIError{HTTPStatus: http.StatusMethodNotAllowed, Err: errors.New("use POST")}
	}
	// No active config, or one without schild: Caddy starts or stops.
	a, err := caddy.ActiveContext().AppIfConfigured("schild")
	if err != nil {
		return caddy.APIError{HTTPStatus: http.StatusServiceUnavailable, Err: errors.New("schild does not run")}
	}
	s := a.(*App).st
	if s == nil {
		return caddy.APIError{HTTPStatus: http.StatusServiceUnavailable, Err: errors.New("schild does not run")}
	}
	err = host_commands.Answer(w, r, func(ctx context.Context, req host_commands.Request) host_commands.Response {
		resp := s.app.Control(ctx, req)
		// Never the answer, which may hold a setup code.
		a.(*App).log.Info("control request", "op", req.Op, "ok", resp.OK)
		return resp
	})
	if err != nil {
		return caddy.APIError{HTTPStatus: http.StatusBadRequest, Err: err}
	}
	return nil
}

var _ caddy.AdminRouter = adminAPI{}
