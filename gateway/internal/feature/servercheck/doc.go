// Package servercheck shows in the dashboard whether the servers are set up safely, for
// example which ports are open and which updates are missing:
//
//   - this server, and the other gateways of the group
//   - app servers behind the gateway, whose agent (schild-agent) delivers a signed report
//   - findings with a severity, and what to do about them. A finding can be accepted
//
// Reports stay on the gateways. A failure here changes nothing for requests.
package servercheck
