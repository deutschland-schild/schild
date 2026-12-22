// Package caddymodule embeds Caddy v2 as the HTTP server of `schild run`.
//
// Architecture: hot-path layer (internal/hotpath). It is the adapter around
// the gate: Caddy terminates HTTP and calls the module http.handlers.schild,
// which delegates to the one gate bound for the process. Proxy mode renders a
// single route; ingress mode adapts the operator's Caddyfile and adds the
// `schild` directive to each site block.
//
// Caddy modules are registered with Caddy's own init() hooks; no gateway
// component is registered that way. This package never imports the SQLite
// store or the management APIs. See gateway/ARCHITECTURE.md.
package caddymodule
