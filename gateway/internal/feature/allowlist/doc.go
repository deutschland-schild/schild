// Package allowlist matches visitor addresses against the local allowlist:
// own IPs, ranges and DynDNS names with expiry.
//
// Architecture: feature layer (internal/feature). The allowlist is local
// only: it is never sent anywhere, and allowlisted requests never produce
// signals. The compiled state is swapped atomically by the app; the request
// path only reads it.
//
// It never imports internal/app or another feature, and never sleeps or uses
// the SQLite store on the request path. See gateway/ARCHITECTURE.md.
package allowlist
