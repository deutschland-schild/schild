package caddymodule

import (
	"log/slog"
	"net/http"
	"net/netip"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// clientOfCaddy is the visitor of a request as Caddy found him, for a Caddy whose sites and
// servers schild does not know.
//
// Caddy reads the headers from the left unless trusted_proxies_strict is set, and a visitor can
// write there what he likes. A block would then hit whom he names, so without it schild counts
// who opened the connection.
func clientOfCaddy(log *slog.Logger) func(*http.Request) (netip.Addr, bool) {
	return func(r *http.Request) (client netip.Addr, throughProxy bool) {
		if trusted, _ := caddyhttp.GetVar(r.Context(), caddyhttp.TrustedProxyVarKey).(bool); !trusted {
			return netip.Addr{}, false
		}
		server, _ := r.Context().Value(caddyhttp.ServerCtxKey).(*caddyhttp.Server)
		if server == nil || server.TrustedProxiesStrict <= 0 {
			ratelog.Warn(log, "trusted_proxies without trusted_proxies_strict: a visitor could name any address as his own, so schild counts the proxy as the client. Add trusted_proxies_strict to the option servers")
			return netip.Addr{}, false
		}
		address, _ := caddyhttp.GetVar(r.Context(), caddyhttp.ClientIPVarKey).(string)
		client, err := netip.ParseAddr(address)
		return client, err == nil
	}
}
