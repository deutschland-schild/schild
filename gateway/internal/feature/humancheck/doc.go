// Package humancheck enforces per-website browser verification ("Kurze
// Prüfung") and Under Attack mode in the gateway.
//
// Architecture: feature layer (internal/feature). Everything runs locally in
// schild: no third-party service, no fingerprinting, no persistent visitor
// identifier, no per-visitor storage. State (keys, per-instance endpoint prefix
// and per-website policies) lives in schild.db under StoreKey; Service loads,
// changes and shares it. The package caddymodule makes it the Caddy module
// schild.humancheck.
//
// It never imports internal/app or another feature, and never sleeps or uses
// the SQLite store on the request path. See gateway/ARCHITECTURE.md.
package humancheck
