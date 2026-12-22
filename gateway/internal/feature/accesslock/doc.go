// Package accesslock enforces the access lock of a website in the gate: the
// protections in force, the maintenance, login and "Kein Zugriff" pages, and
// the login form at LoginPath with its limits.
//
// Architecture: feature layer (internal/feature). Who passes is
// contract/access.Decide; this package holds the protections and the pages.
// The state lives in schild.db under StoreKey.
//
// It is the module schild.accesslock (caddymodule). Service is the module in one
// config: it loads and changes the state. AccessLockState outlives a reload: the protections in
// force and the wrong passwords counted, so that a reload opens no website and gives
// nobody new tries.
//
// It never imports internal/app or another feature, and never sleeps or uses
// the SQLite store on the request path. See gateway/ARCHITECTURE.md.
package accesslock
