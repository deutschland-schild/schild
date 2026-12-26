// Package behaviour stops clients that attract attention over several requests.
//
// # Problem
//
// One wrong password is no attack, and hundreds in a minute are. A single request does not
// show the difference, so this module counts:
//
//   - scenarios (e.g. many failed logins, or a search for files such as /.env)
//   - rate limits per route (e.g. 10 logins in a minute)
//   - attacks from many addresses at once (e.g. a wave of failed logins on one route)
//
// What follows depends on the mode:
//
//   - observe: it is only counted what would have happened
//   - block: the client is blocked for a time, 15 minutes at first and longer when it
//     comes back. Over a rate limit it has to wait
//   - respond, for attacks from many addresses: the route or the account under attack is
//     slowed down, or requests of the same shape are refused. No address is blocked
//
// It also holds the blocks a person or an agent sets for the whole gateway. Those the owner of
// a website sets for it belong to the module schild.blocked_addresses.
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
// The hot path asks at three moments of a request: before the WAF, when the WAF let it pass,
// and when it is over (CalledFromHotPath). Others can use:
//
//   - Blocks: the dashboard and the agent API show, set and lift the blocks of clients
//   - ReleasesIncidents: the owner of a website ends the block of a visitor it needs
//     (IntegrationEndpoints)
//   - Rules: the dashboard shows scenarios, limits and waves, and changes their settings
//   - EndsBlocks: the allowlist ends the block of an address that becomes an own one
//
// `schild preflight` asks which changed settings a start would not apply (PreflightChecks).
//
// In a group of gateways the settings are shared (SharedValues). The service itself
// fulfils cluster.SharedBlocks and SharedCounts: a block of the group starts and ends under the locks of the engine, like one that starts here.
//
// `schild firewall` runs next to the gateway. It gets the blocks from the agent API and keeps
// them in the firewall of the host.
//
// # Implementation idea
//
// An engine judges every request, and the rest stands around it:
//
//	request --> Answer --> behaviour_engine --> events, incidents
//	                             |          ^
//	                             v          |
//	                         keptBlocks   groupBlocks <--> group
//	                             |
//	                             v
//	                         schild.db
//
// # Implementation details
//
//   - Answer: takes from a request what the engine judges it by, and writes the
//     page for a client that is stopped.
//   - behaviour_engine: counts, and decides about blocks and limits. It keeps all of it in
//     memory and waits for nobody.
//   - keptBlocks: writes blocks over 24 h, so that a restart does not end them. When its
//     queue is full, a write is skipped and logged, and the block still runs.
//   - groupBlocks: hands the blocks decided here to the group and starts and ends those of
//     the others. The package group_blocks has the rules. When the group cannot be read,
//     the next round tries again.
//   - Blocks and counts outlive a reload. A config that does not fit the settings people
//     changed is refused. At the start of the gateway those settings are left out instead,
//     and the log and the dashboard say so.
package behaviour
