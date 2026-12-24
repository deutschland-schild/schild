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
// HotPath is what the core asks of the module. A build without the module is refused.
//
// In a Caddyfile the directive schild puts a site behind the checks:
//
//	shop.example {
//		schild
//		reverse_proxy app:8080
//	}
//
// ConnectionLimitsWrapper and RequestSeenHandler name what schild puts into every server
// of a config itself.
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
// TEMPORARY: the gate asks the contracts of the features. Each of them gets a stage whose
// interface lies here (RFC-0174).
//
// # Implementation details
//
//   - The gate, its counts and the open connections outlive a reload (impl.HotPathState).
//     A service holds what belongs to one config: the features to ask.
//   - A request that cannot be inspected gets 503: no rules yet, no free slot, a check that
//     takes too long, a panic.
//   - A listening socket stays open over a reload (impl/reload_socket), so that no visitor
//     loses a connection.
//   - Nothing waits for the database during a request. Events and incidents go to a queue.
package hot_path
