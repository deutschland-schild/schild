// Package impl answers the integration API:
//
//	call --> host --> capacity --> key or session --> limits --> capability --> operation
//	          |          |               |              |            |
//	         403        429             401            429          403
//
// Each step can refuse the call, and the first ones cost the least.
//
//   - host: a call from a browser or for a host that is not allowed is refused
//   - capacity: all portals together, so that the dashboard stays usable
//   - key or session: a session is checked against what its key allows now. Rights taken
//     from the key end the sessions that have them
//   - limits: calls in a minute and calls at once, for each key and each session
//   - capability: every operation names what the session needs (routes.go)
//   - operation: reads with the website of the session in every query. A change counts
//     against the budget of its website and of the gateway
//
// The answer is kept back until it is complete, at most 1 MiB. The limits and budgets lie in
// IntegrationAPIState and outlive a reload.
package impl
