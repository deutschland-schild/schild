// Package bots tells which bot a client says it is, and whether that is true.
//
// # Problem
//
// Many requests come from bots, and anybody can write the name of a known one into the user
// agent. For each request a gateway needs to know:
//
//   - the bot of the catalogue (e.g. Googlebot, GPTBot), in categories such as search_engine
//   - whether the address of the client belongs to that bot, by the address ranges its
//     operator publishes, or by its name in the DNS (off by default)
//
// The monitoring also shows which bots do not keep to the robots.txt of a website. This is
// only shown, not enforced.
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
//   - BotMatcher: the gate asks it for each request. No answer waits for the network
//   - BotDirectory: what the pages and the monitoring show of the catalogue, of the
//     verification and of the robots.txt of a website
//
// # Implementation idea
//
// The catalogue comes with the release, and the bot of a request is looked up in memory. What
// that needs from the network is fetched in the background:
//
//	user agent --> userAgentCache --> userAgentMatcher --> bot, category
//	                                                        |
//	address --> addressRanges, reverseDNSVerifier --> verified, claimed, mismatch or stale
//	                  ^                  ^
//	       published_ranges        DNS resolver      upstream --> RobotsObserver --> monitoring
//
// BotDetector does the first two lines, BotsService starts and stops it all for one config.
//
// # Implementation details
//
//   - userAgentMatcher: the longest token of the catalogue wins.
//   - addressRanges: those of the release until newer ones are fetched. When a fetch fails,
//     the last good ones stay. After 30 days they are stale and verify nobody.
//   - reverseDNSVerifier: only with bots.verify.fcrdns. A name that is not known yet is looked
//     up later, and until then the ranges decide.
//   - RobotsObserver: only with the monitoring, in proxy mode.
//   - BotsState has what was fetched, so a reload does not lose it. A restart does.
package bots
