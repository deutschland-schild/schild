// Package accesslock enforces the access lock of a website in the gate: the
// protections in force, the maintenance, login and "Kein Zugriff" pages, and
// the login form at LoginPath with its limits.
//
// Architecture: feature layer (internal/feature). Who passes is
// contract/access.Decide; this package holds the protections and the pages.
// The state lives in schild.db under StoreKey; the app loads it, changes it
// and swaps it in with Store.
//
// It never imports internal/app or another feature, and never sleeps or uses
// the SQLite store on the request path. See gateway/ARCHITECTURE.md.
package accesslock
