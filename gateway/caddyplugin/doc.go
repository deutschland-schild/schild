// Package caddyplugin lets Caddy v2 builds made with xcaddy import Schild:
//
//	xcaddy build --with github.com/deutschland-schild/schild/gateway/caddyplugin
//
// With that Caddy, an existing Caddyfile gets Schild protection by adding the
// one `schild` directive to a site block, before the handlers schild has to
// inspect (the directive is ordered before `redir`, as in the embedded Caddy
// of `schild run`):
//
//	example.com {
//	    schild {
//	        config /etc/schild/schild.yaml
//	    }
//	    reverse_proxy localhost:8080
//	}
//
// or plain `schild` for the default schild.yaml ($SCHILD_CONFIG, else
// /etc/schild/schild.yaml). The directive is the same http.handlers.schild
// module of internal/hotpath/caddymod that `schild run` uses; this package
// brings its missing half: the Caddy app module `schild` (caddy.app.schild)
// that owns the Schild instances when nothing is bound with caddymod.Bind.
//
// # Reload lifecycle
//
// The Schild instance (config store, WAF, gate, dashboard, loops) is held in
// a caddy.UsagePool, keyed by its data directory. Every config that uses the
// directory holds one reference (state.go):
//
//   - Provision checks the schild.yaml and opens nothing;
//   - Start starts the instance, unless one runs;
//   - on Caddy's event "started" the instance that runs takes the settings
//     over: same gate, same counters, no second SQLite handle, no listener
//     closed. A setting that only a start reads refuses the reload;
//   - a load that fails before that has changed nothing;
//   - a stop, or a config without schild, releases the last reference: loops
//     cancelled, listeners shut down, events and summaries flushed, SQLite
//     closed (app.App.Stop).
//
// # Standalone binary unaffected
//
// In the `schild` binary (and in tests that call caddymod.Bind) a gate is
// bound for the whole process; the handler of internal/hotpath/caddymod uses
// that gate and never asks this package. This package's app module exists
// only in a Caddy that imports it.
package caddyplugin
