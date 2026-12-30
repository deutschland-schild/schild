// Package caddymodule embeds Caddy v2 as the HTTP server of `schild run`.
//
// Architecture: hot-path layer (internal/hotpath). It is the adapter around
// the gate: Caddy terminates HTTP and calls the module http.handlers.schild,
// which delegates to the one gate bound for the process. The Caddyfile of the
// operator has the directive `schild` in each site block, and its settings in the global
// option `schild`.
//
// Caddy modules are registered with Caddy's own init() hooks; no gateway
// component is registered that way. This package never imports the SQLite
// store or the management APIs. See gateway/ARCHITECTURE.md.
package caddymodule
