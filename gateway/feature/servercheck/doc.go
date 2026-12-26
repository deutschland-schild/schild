// Package servercheck shows whether the servers are set up safely, and what to do about it.
//
// # Problem
//
// A gateway stops attacks on a website, but not one on a server with an open database port
// or updates that are missing. The check looks at the server, changes nothing, and explains
// each finding with a severity and often a command that fixes it. The dashboard shows:
//
//   - this server, and the other gateways of the group
//   - app servers behind the gateway, whose agent (schild-agent) delivers a signed report
//   - findings that are accepted, such as a port that a firewall in front of the server
//     closes. They are not counted as open, until their severity rises
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
//   - CheckedHosts: the servers, their findings and their agents. The endpoints of the
//     dashboard show them
//   - Servers: the Server card on the overview of the dashboard
//   - the monitoring shows the system of this server that its report names
//   - in a group the gateways get the reports of each other, and share the accepted findings
//   - `schild check` runs the check on the host, and `schild check install` sets it up as a
//     daily one
//   - a Caddyfile with a log file that Caddy does not rotate itself gets a warning
//
// # Implementation idea
//
// Three ways lead to the stored reports (contracts/host-check.md, sections 1, 3 and 5 to 7):
//
//	schild check --> report directory --> ImportLocalReports ----+
//	(a process of its own on the host)                           |
//	                                                             v
//	schild-agent --> agent listener --> verifyAndStoreReport --> HostInventory --> CheckedHosts
//	(app server)     (TLS, limits)                               ^ (schild.db)
//	                                                             |
//	other gateway --> UpsertPeerReport --------------------------+
//
// The check itself runs without the gateway: host_check looks at the server, host_cli is the
// command line, host_setup installs the systemd units, and host_agent delivers for an app
// server.
//
// # Implementation details
//
//   - Requests go on whatever happens here. After a failure at the start the dashboard shows
//     no servers, and the log says why.
//   - The report directory is only read, once a minute and when the dashboard asks.
//   - An agent enrols with a one-time code, and an admin confirms its fingerprint. Only
//     reports with the signature of such an agent count, and the answer to them is never an
//     instruction.
//   - The agent listener has a port of its own. AgentListenerLimits bound what senders can
//     cost, and what they used up outlives a reload.
//   - Reports stay on the gateways of the group.
package servercheck
