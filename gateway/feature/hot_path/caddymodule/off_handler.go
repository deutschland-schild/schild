package caddymodule

import (
	"net/http"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() { caddy.RegisterModule(OffHandler{}) }

// OffHandler is the Caddy module http.handlers.schild_off, `schild off` in a site block:
// the site reaches its backend without schild on purpose. It passes every request on and
// asks no gate. It is there to be found in the config (site_routes.SiteRoute.Off), so that
// the check can tell a site without schild on purpose from one that forgot it.
type OffHandler struct{}

// CaddyModule gives the handler a name below http.handlers, where Caddy looks for it.
func (OffHandler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.schild_off", New: func() caddy.Module { return new(OffHandler) }}
}

func (OffHandler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	return next.ServeHTTP(w, r)
}

// UnmarshalCaddyfile reads `schild off`, without a block.
func (*OffHandler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // schild
	d.NextArg()
	if d.NextArg() {
		return d.ArgErr()
	}
	for d.NextBlock(0) {
		return d.Errf("`schild off` takes no options")
	}
	return nil
}

// isOff reports whether the directive is `schild off`. It leaves h where it is.
func isOff(h httpcaddyfile.Helper) bool {
	ahead := *h.Dispenser
	return ahead.Next() && ahead.NextArg() && ahead.Val() == "off"
}

var (
	_ caddyhttp.MiddlewareHandler = OffHandler{}
	_ caddyfile.Unmarshaler       = (*OffHandler)(nil)
	_ caddyfile.Unmarshaler       = (*Handler)(nil)
)
