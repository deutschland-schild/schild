// Package dashboard is the page in the browser where the operator of the gateway sees and
// changes what it does.
//
// # Problem
//
// The operator wants to know what schild does, and to correct it without a shell:
//
//   - what happens (e.g. requests, attacks, why a visitor was blocked, and the unblock)
//   - rules, limits and blocks
//   - each website (e.g. its traffic, its alerts)
//   - what is stored about an address (search, export, deletion)
//
// Who gets in:
//
//   - accounts with a password. The first one needs the setup code from the server log
//   - from the server itself only (127.0.0.1:8788), unless its setting listen says otherwise
//
// It loads nothing from a third party and sends nothing to one.
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
//   - ProvidesDashboardEndpoints: other modules add their endpoints with it. The dashboard
//     calls them after it checked the session
//   - Pages: answers that the agent API and the integration API give too, also while the
//     dashboard is switched off
//   - ReadsListener: commands on the host ask where it listens
//
// # Implementation idea
//
// It answers on a port of its own, never on that of the websites:
//
//	browser --> checkHost --+--> webui (pages)
//	                        |
//	                        +--> requireSession --> operation of the API --> schild.db
//	                        |                          |                      (change and
//	                        +--> login, setup          +--> other modules      audit entry)
//
// # Implementation details
//
//   - checkHost: refuses a host name it does not know, against DNS rebinding
//     (dashboard.allowed_hosts).
//   - login, setup: five attempts for each address in 15 minutes. The first password needs
//     the setup code, also from the server itself.
//   - the setup code lives as long as the gateway, not as a config. It ends with the first
//     password, also with one that arrives from the group. The running gateway answers
//     `schild dashboard setup-code` and `reset-password`, also while the dashboard is
//     switched off.
//   - requireSession: 401 without a session. A change needs the Origin of the dashboard and
//     the CSRF token of the session as well, or it is refused with 403.
//   - operation: contracts/api/client-dashboard.openapi.yaml, one file for each subject. A
//     change and its audit entry are one transaction where both lie in schild.db.
//   - The answers contain full addresses of visitors.
package dashboard
