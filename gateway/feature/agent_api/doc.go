// Package agent_api is the agent API: programs on this server read what schild sees and change
// what their token allows.
//
// # Problem
//
// A script or an AI agent should help the operator without the password of the dashboard, and
// with no more rights than it needs. It can use:
//
//   - status, numbers, requests, events and incidents (e.g. an incident with the
//     pseudonym of its client)
//   - rule repositories and rules, exceptions, and a test of a sample request
//   - blocks of single clients, and their handoff to the firewall of the host
//   - what other modules add (e.g. the crawler policy, the portal keys)
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
// Programs call /agent/v0 with a bearer token (`schild token add`). The API describes itself at
// /agent/v0/openapi.json (contracts/api/gateway-agent.openapi.yaml).
//
//   - It has a listener of its own, on loopback unless schild runs in a container.
//   - It never takes the session of the dashboard, and the dashboard takes no token.
//   - Every token has one scope. What it may write is in contractapi.WriteOperations;
//     everything else only reads.
//
// Other modules add their endpoints with ProvidesAgentEndpoints. The dashboard turns the whole
// API on and off with AgentAPI.
//
// # Implementation idea
//
//	call --> host, token --> limits --> endpoint --> answer --> call log
//	             |             |           ^
//	          403, 401        429      own ones and those of other modules
//
// The first two refuse a call before an endpoint runs.
//
// # Implementation details
//
//   - host, token: a call from a browser or for another host is refused. A call without
//     a valid token learns nothing.
//   - limits: calls in a minute, calls at once, and changes in an hour, for each token.
//   - endpoint: one of this module that writes checks the scope of its token itself. A change
//     gets an origin in the audit log.
//   - answer: kept back until it is complete, at most 1 MiB. Streams go out at once and
//     end when their token is revoked.
//   - call log: written in the background. When its queue is full, the row is dropped.
//   - The switch (persistentSwitchState), the limits and the calls that wait for the log lie
//     in AgentAPIState and outlive a reload.
package agent_api
