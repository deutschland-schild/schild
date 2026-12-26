// Package preflight is what schild looks at before it starts.
//
// # Problem
//
// A gateway that refuses its config after the old one has stopped is an outage. Whoever
// changed a setting or moved a file wants to know before:
//
//   - whether schild would start with this config, and what it says when it would not
//   - what is not as it should be on this host, although schild starts
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
//   - ProvidesPreflightChecks: a module says with it what it checks (in its internal/for_preflight.go)
//   - DroppedSettings: settings of the dashboard that a start would not apply, also for
//     `schild status`
//
// The package is the contract only. cmd/schild/internal/preflight asks for the checks, because they are
// part of the program schild and of no Caddy with the plugin: `schild preflight` prints what it
// finds, with exit 1 when schild would refuse to start. `schild run` makes the same checks before
// Caddy starts, and prints nothing but the reason it refuses for.
//
// # Implementation idea
//
// Nothing runs yet, so there is no service to ask. Each check gets the path of the config and
// reads its own settings from it:
//
//	config --> modules load --+--> keys, Caddyfile, disk budget ------+--> schild run: refuses
//	                          |                                       |
//	                          +--> stored settings, host, addresses --+--> schild preflight: lines
//
// # Implementation details
//
//   - keys: a test key or the CA of the test lab is refused in production.
//   - modules load: Caddy makes every module from its JSON and checks it, as at a start.
//   - What is no matter of a module stays with its owner in the core: the Caddyfile with
//     core/caddy_config, and the data directory and the address of health_listen with the
//     command.
//   - It changes nothing on the host, and opens schild.db only when it exists and has the
//     schema of this version.
package preflight
