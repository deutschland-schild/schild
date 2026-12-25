// Package caddymodule embeds Caddy v2 as the HTTP server of `schild run`.
// Every request passes the Caddy module http.handlers.schild. The Caddyfile of the operator
// is adapted with Caddy's stock Caddyfile adapter, and every site block uses the directive
// `schild` (core/caddy_config, ADR-0014). Caddy does TLS and ACME as stock Caddy of the
// pinned version.
//
// The handler, the directive and the wrapper around the connections are modules
// of the hot path (internal/feature/hot_path/caddymodule), which also puts the wrapper into
// every server.
//
// Standard Caddy modules are compiled in as in the stock `caddy` binary
// (modules/standard), so a Caddyfile behaves as with stock Caddy for
// everything schild does not decide. The stock coraza-caddy module
// (http.handlers.waf) is compiled in as well, for operators who build their
// own Caddy routes; schild does not use it: it needs per-request decisions
// (mode, rule sources with their own state), fail-closed timeouts,
// hard limits and an atomic rule swap, which the stock module (one static WAF
// per config load) does not offer. Both use the same Coraza and the same CRS.
package caddymodule

import (
	"errors"

	"github.com/caddyserver/caddy/v2"
	_ "github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile" // stock Caddyfile adapter
	_ "github.com/caddyserver/caddy/v2/modules/standard"          // every module of the stock caddy binary
	_ "github.com/corazawaf/coraza-caddy/v2"                      // stock http.handlers.waf for custom routes
)

// CheckHandler names the module that a build lacks when it has no handler schild. Every
// config of schild names that handler, and Caddy would only say that it does not know it.
func CheckHandler() error {
	if _, err := caddy.GetModule("http.handlers.schild"); err != nil {
		return errors.New("schild: this build has no module schild.hot_path, and it is required: nothing would check the requests. Build it with github.com/deutschland-schild/schild/gateway/caddyplugin/standard")
	}
	return nil
}

// CaddyVersion is the version of the embedded Caddy (module version from the
// build info; "unknown" without it).
func CaddyVersion() string {
	simple, _ := caddy.Version()
	return simple
}
