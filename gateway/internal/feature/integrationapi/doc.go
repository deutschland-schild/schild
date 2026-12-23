// Package integrationapi is the integration API: the backend of a portal, of a hoster or an
// agency, shows its customers what schild does for their website. They never sign in to
// schild. For one website a portal can:
//
//   - read traffic and events (e.g. a report of the last 7 days)
//   - set rule exceptions and blocks, and release a client
//   - use what other modules add (e.g. the allowlist, access protection)
//
// A portal has a key (`schild portal add`) and opens a short session with it for one
// website. No handler takes a website from the request: it comes from the verified token. An
// id of another website (an event, an exception) answers as an id nobody knows.
//
// The API has a listener of its own (ADR-0009, contracts/api/integration.openapi.yaml). No
// route of the dashboard or the agent API is served on it, and a token of one is never
// accepted on another.
//
// A module adds its own operations with ProvidesIntegrationEndpoints.
package integrationapi
