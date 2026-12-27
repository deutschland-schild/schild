// Package hot_path is the way of a request: what is checked, in which order, and that no
// request reaches the website unchecked.
//
// # Problem
//
// Many features have a say in a request: an access lock answers it, a rule blocks it, the
// monitoring counts it. The order decides about security. A lock that comes after the
// answer of a crawler rule lets something through, and a check that fails must not end in
// a request that passes.
//
// Every request also costs memory and time before anybody knows whether it is an attack.
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
// HotPath is what the app module schild asks of the module. A build without it is refused.
//
// A feature that has a say in a request has the interface CalledFromHotPath in its top package,
// with a value for a build without it next to it (geo.NoGeo). The hot path knows these features
// by name and finds them in Connect. This package has what the two sides hand each other: the
// RequestFacts, the StageResult and the Inspection.
//
// Who wants to know what became of a request listens: ProvidesFinishedStage hands out a
// FinishedStage, which gets the FinishedRequest. The hot path does not know who that is.
//
// hard_limits says what no request may be over, with rules or without. waf reads a body
// within them, and `schild logcheck` checks old access logs against them.
//
// The Caddy module is called schild.limits, because the limits are what an operator sets in it.
//
// In a Caddyfile the directive schild puts a site behind the checks:
//
//	shop.example {
//		schild
//		reverse_proxy app:8080
//	}
//
// RequestSeenRoute and HideServerHeadersRoute are the routes that schild puts into every server
// of a config itself.
//
// The module has rules for that config (internal/for_caddy_config.go). It refuses one with a site
// that reaches a backend without schild, unless its site block says `schild off`
// (internal/no_backend_without_schild), and puts the limits of connections around every server
// (internal/hardened_servers). It also keeps open WebSockets over a reload, and bounds how long a
// stop waits for running requests.
//
// # Implementation idea
//
//	Caddy --> listener --> limits of connections --> handler --> gate --> next handler
//	                                                              |
//	                                                 geo, allowlist, access lock, crawlers,
//	                                                 behaviour, browser check, rules
//
// The gate asks one feature after the other. Each may answer the request, and then nobody
// after it sees it. Before the rules read a body, the admission looks whether there is
// room for it.
//
// The module waf reads the body through the guard of the gate, which counts its bytes and
// the pace it comes in with. Without the module waf the gate holds the body itself: hard
// limits, scenarios and the login detection work without rules too.
//
// The hot path counts the requests of the last 24 hours itself, by what became of them
// (HotPath.RequestCounts). What only one feature wants to know of them that feature counts,
// as a FinishedStage.
//
// Of every request there is one FinishedRequest. The gate fills it on the way, with what the
// stages say, and hands it to the listeners at the end. It keeps nothing else of a request.
//
// # Implementation details
//
//   - The gate, its counts and the open connections outlive a reload (internal.HotPathState).
//     A service holds what belongs to one config: the features to ask.
//   - A request that cannot be inspected gets 503: no rules yet, no free slot, a check that
//     takes too long, a panic.
//   - A WebSocket holds its request until it ends, so the gate counts the open ones and
//     knows which began on a config before (internal/request_path, openStreams). Caddy has no numbers
//     for them.
//   - A listening socket stays open over a reload (internal/reload_socket), so that no visitor
//     loses a connection.
//   - Nothing waits for the database during a request. Events and incidents go to a queue.
package hot_path
