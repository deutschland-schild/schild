// Package app is the composition root of `schild run`: it loads configuration,
// opens local storage, wires the request gate, rule repositories, HTTP
// listeners and background loops, and orchestrates graceful shutdown.
//
// File layout inside this package:
//   - app.go, lifecycle.go, loops.go: App struct, New, Run, and component lifecycle
//   - listeners.go: embedded Caddy startup, dashboard TLS/HTTP, and readiness listener
//   - settings.go, stored.go: config overlays, runtime Apply, and WAF eval limits
//   - agentapi.go, agentswitch.go, integrationapi.go, control.go: management API wiring
//   - audit.go, audit_system.go, audithints.go: audit log wiring
//   - routes.go, ingress.go, ingressload.go, sites.go: the Caddyfile that runs, its checks and the routes behind it
//   - access.go, behaviour.go, blocks.go, bots.go, crawlers.go, exceptions.go,
//     firewall.go, hosts.go, humancheck.go, localrules.go, monitoring.go,
//     rulestate.go, sitecontrols.go: feature adapters wired into App
//   - cluster_*.go: node-to-node group sync
package app
