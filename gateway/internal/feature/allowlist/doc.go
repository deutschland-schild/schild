// Package allowlist matches visitor addresses against the local allowlist:
// own IPs, ranges and DynDNS names with expiry.
//
// Architecture: feature layer (internal/feature). The allowlist is local
// only: it is never sent anywhere, and allowlisted requests never produce
// signals. The request path only reads the compiled entries.
//
// It is the module schild.allowlist (caddymodule). Service is the module in one
// config: it fills the list from schild.yaml and schild.db, and changes it. AllowlistState
// outlives a reload: the addresses of DynDNS names cannot be looked up while Caddy
// waits for the new config.
//
// It never imports internal/app or another feature, and never sleeps or uses
// the SQLite store on the request path. See gateway/ARCHITECTURE.md.
package allowlist
