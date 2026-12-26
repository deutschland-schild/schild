// Package metrics shows how the gateway does as numbers for Prometheus (schild_*).
//
// The operator reads them at /metrics on a listener of the module (metrics.listen). No label carries data
// of a visitor: no IP address, no path and no user agent.
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
// ProvidesMetrics is the module. Who counts something finds it in Connect, keeps the Metrics and
// increments its counter there. NoMetrics stands in when the build has no such module:
// its counters work, and nobody reads them.
//
//	with, err := builtModules.FindOrAbsent(metrics.NoMetrics)
//	...
//	with.Metrics().ExportSent.WithLabelValues("nats").Inc()
//
// # Implementation idea
//
// All counters are fields of one struct, on a registry of its own:
//
//	gate, event log, waf, ... --> Metrics (counters) --> Handler --> GET /metrics
//
// A feature with numbers of its own, such as crawlers, registers a collector at
// Metrics.Reg instead, which is asked when somebody reads.
//
// # Implementation details
//
//   - The counters outlive a reload (internal.MetricsState). A counter that starts again at
//     zero looks like a restart to Prometheus.
//   - A state that outlives a reload takes the counters from its first config only: they
//     are the same in every other one, and requests already use them.
//   - /healthz and /readyz are on the listener too: the health check of the image asks there. A
//     build without this module has them on the health listener of the core only.
//   - Load opens the port, so an address in use refuses a start and a reload. During a reload
//     both configs may have it (own_listener).
package metrics
