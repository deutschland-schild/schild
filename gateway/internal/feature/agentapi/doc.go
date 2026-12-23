// Package agentapi is the agent API: programs on this server read what schild
// sees and change what their token allows:
//
//   - status, numbers, requests, events and incidents (e.g. an incident with the
//     pseudonym of its client)
//   - rule repositories and rules, exceptions, and a test of a sample request
//   - blocks of single clients, and their handoff to the firewall of the host
//   - what other modules add (e.g. the crawler policy, the portal keys)
//
// It has a listener of its own, on loopback unless schild runs in a container,
// and takes bearer tokens only: never the session of the dashboard, and the
// dashboard takes no token. Every token has one scope. What it may write is in
// contractapi.WriteOperations; everything else only reads. The API describes
// itself at /agent/v0/openapi.json (contracts/api/gateway-agent.openapi.yaml).
//
// A module adds its own operations with ProvidesAgentEndpoints. The dashboard turns the
// whole API on and off with HasSwitch.
package agentapi
