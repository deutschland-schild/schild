// Package integration_api is the integration API: the backend of a portal, of a hoster or an
// agency, shows its customers what schild does for their website.
//
// # Problem
//
// The customers never sign in to schild, and one must not see the website of another. For one
// website a portal can:
//
//   - read traffic and events (e.g. a report of the last 7 days)
//   - set rule exceptions
//   - use what other modules add (e.g. blocks, the allowlist, access protection)
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
// A portal has a key (`schild portal add`) and opens a short session with it for one website.
// The API has a listener of its own (ADR-0009, contracts/api/integration.openapi.yaml). No
// endpoint of the dashboard or the agent API is served on it, and a token of one is never
// accepted on another.
//
//   - ProvidesIntegrationEndpoints: other modules add their endpoints with it
//   - the agent API has endpoints that change what a key may do on a website, also while
//     the listener of this API is closed
//
// # Implementation idea
//
//	call --> host --> capacity --> key or session --> limits --> capability --> endpoint
//	          |          |               |              |            |
//	         403        429             401            429          403
//
// Each step can refuse the call, and the first ones cost the least.
//
// # Implementation details
//
//   - No handler takes a website from the request: it comes from the verified token. An id of
//     another website (an event, an exception) answers as an id nobody knows.
//   - host: a call from a browser or for a host that is not allowed is refused.
//   - capacity: all portals together, so that the dashboard stays usable.
//   - key or session: a session is checked against what its key allows now. Rights taken
//     from the key end the sessions that have them.
//   - limits: calls in a minute and calls at once, for each key and each session.
//   - capability: every endpoint names what the session needs (routes.go).
//   - endpoint: reads with the website of the session in every query. A change counts
//     against the budget of its website and of the gateway.
//   - The answer is kept back until it is complete, at most 1 MiB.
//   - The limits and budgets lie in IntegrationAPIState and outlive a reload.
package integration_api
