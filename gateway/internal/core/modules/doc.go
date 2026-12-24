// Package modules is what the core and its modules know of each other. A module is a
// feature that a build can leave out (RFC-0153); the core imports none.
//
// # Idea
//
// The core asks a module only what any module could answer. For each such question there is
// a small interface, and a module says what it has to say by implementing it: nobody
// registers anything. What only one feature can fulfil lies in the folder of that feature.
//
// A module has two parts. The factory is the Caddy module with the settings, and is there
// before the gateway of a config is. The service does the work, and implements every
// interface whose comment does not name the factory.
//
// # What the core asks
//
//   - SchildServiceFactory and SchildService: how a module is built, started and stopped
//     (module.go, slots.go).
//   - ProvidesSiteBlocks, ChangesCaddyConfig, ChecksCaddyConfig, ChecksUnknownSites: its part in
//     the config of Caddy, all of the factory, because a config is checked before there is a
//     service.
//   - PausesChangesDuringReload, HasWebsiteSettings, ChecksChangedSettings: what a reload has
//     to know.
//   - TakesRequests: who takes the requests of the websites, and whether it is ready.
//   - ReloadsOnSignal: who reads files again after SIGHUP.
//   - ProvidesMetricsHandler: who answers on listen.metrics.
//   - ChangesSettings, UsesSettings: who changes settings of schild.yaml while the gateway
//     runs, and who prepares them.
//   - ProvidesOwnListener, ChecksOwnListener: what it opens, and whether that would work.
//
// # What a module gets
//
// SchildCore goes to every Build. ConnectsToOthers finds the other modules with FindAll,
// FindRequired and FindOrAbsent of BuiltModules.
package modules
