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
// The Schild instance (config store, WAF, gate, dashboard, loops) of a
// schild.yaml is held in a caddy.UsagePool, keyed by the resolved schild.yaml
// path, its content digest and its data directory. Every http.handlers.schild
// handler holds one reference (Provision: LoadOrNew, Cleanup: Delete):
//
//   - a `caddy reload` that keeps the schild.yaml shares the running instance
//     (refcount up, same gate, no reset of counters and no second SQLite
//     handle);
//   - a reload that names another schild.yaml or changes the file replaces it:
//     the instance of the same data directory is stopped before the new one
//     starts (its listeners have to be free), and the pool entry of the old
//     key ends with its last handler;
//   - a stop, or a config without the schild directive, releases the last
//     reference: the instance stops (loops cancelled, listeners shut down,
//     events and summaries flushed, SQLite closed) through
//     app.App.Stop, which the Destruct of the pool calls.
//
// # Standalone binary unaffected
//
// In the `schild` binary (and in tests that call caddymod.Bind) a gate is
// bound for the whole process; the handler of internal/hotpath/caddymod uses
// that gate and never asks this package. This package's app module exists
// only in a Caddy that imports it.
package caddyplugin
