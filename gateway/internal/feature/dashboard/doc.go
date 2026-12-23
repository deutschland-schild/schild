// Package dashboard is the page in the browser where the operator of the gateway sees
// and changes:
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
// Other modules add their part with ProvidesDashboardEndpoints.
package dashboard
