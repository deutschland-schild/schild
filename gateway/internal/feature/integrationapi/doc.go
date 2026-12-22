// Package integrationapi is the integration API of `schild run` (ADR-0009,
// ADR-0009, contracts/api/integration.openapi.yaml): the backend of a hoster's
// or an agency's portal opens a short session for one website with its
// portal key and reads that website's traffic and events with it, and sets
// its rule exceptions. Customers never sign in to schild.
//
// The API has a listener of its own. No route of the dashboard or the agent
// API is served on it, and a token of one is never accepted on another: a
// portal key and a session token have their own formats and are looked up in
// their own store.
//
// A session is bound to one website. No handler takes a website from the
// request: it comes from the verified token, and every read of the store, the
// rings and the audit log names it. An id of another website (an event, an
// exception) answers as an id nobody knows.
//
// The API itself lies in impl. This package is its contract for the modules
// that add to it (RFC-0153).
package integrationapi
