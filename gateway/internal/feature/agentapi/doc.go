// Package agentapi is the agent API of `schild run` (FEAT-11,
// contracts/api/gateway-agent.openapi.yaml, FEAT-11, FEAT-13): a dedicated
// loopback listener with bearer tokens only, /agent/v0, described by its own
// OpenAPI document at /agent/v0/openapi.json (FEAT-13). It reads; the only
// writes are those of contractapi.WriteOperations, each for tokens with its
// write scope: rule repositories and rules (ADR-0004), single blocks (FEAT-13), rule
// exceptions (ADR-0006) and the crawler policy (FEAT-07). Session cookies are never
// accepted here and tokens never on the dashboard listener.
package agentapi
