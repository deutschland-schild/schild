// Package settings_introspection shows which value of a setting applies on which gateway, and
// where it comes from (RFC-0182).
//
// # Problem
//
// A line in the Caddyfile applies whatever somebody sets in the dashboard. The gateways of a
// group share the values of the dashboard, but each has a Caddyfile of its own. So one click can
// work on one gateway and not on the other, and nobody sees it.
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
//   - [ProvidesSettingsIntrospection]: a module says which of its settings people can change in
//     the dashboard, and what they are now. Every other setting is found without it.
//
// The dashboard API has the operation getSettingsIntrospection.
//
// # Implementation idea
//
//	(1) waf, behaviour, storage, agent_api --+
//	(2) schild { … } ------------------------+
//	(3) the rest of the Caddyfile -----------+--> the list --> the comparison --> dashboard
//	(4) the other gateways ------------------+
//
// It is for display only: nothing in a gateway depends on it, and no gateway uses a value of
// another one (ADR-0019).
//
// # Implementation details
//
//   - For (2) it makes an empty copy of every module, fills it as Caddy does at a start and reads
//     the settings off it. The copy never starts.
//   - For (3) it gets the whole config, which can hold a secret anywhere. The code names what may
//     be shown. The rest has only a hash, and the config is not kept.
//   - The hash is keyed with the key of the group when it leaves the gateway.
//   - A gateway that does not answer in time, or runs an earlier release, is named, and nothing is
//     said about its settings.
//   - In a Caddy of the operator's own schild does not know the websites. They are left out then.
package settings_introspection
