// Package agentapi is the agent API of `schild run` (MVP-21,
// contracts/api/gateway-agent.openapi.yaml, DECISIONS D33): a dedicated
// loopback listener with bearer tokens only, /agent/v0, described by its own
// OpenAPI document at /agent/v0/openapi.json (D61).
//
// It reads; the only writes are those of contractapi.WriteOperations, each for
// tokens with its write scope: rule repositories and rules (D73), single
// blocks (D42), rule exceptions (D54) and the crawler policy (D57). Session
// cookies are never accepted here and tokens never on the dashboard listener.
package agentapi
