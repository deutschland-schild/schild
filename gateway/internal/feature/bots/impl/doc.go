// Package impl looks the bot of a request up in memory. What it needs from the network is
// fetched in the background:
//
//	user agent --> userAgentCache --> userAgentMatcher --> bot, category
//	                                                        |
//	address --> addressRanges, reverseDNSVerifier --> verified, claimed, mismatch or stale
//	                  ^                  ^
//	       published_ranges        DNS resolver      upstream --> RobotsObserver --> monitoring
//
// BotDetector does the first two lines, BotsService starts and stops it all for one config:
//
//   - userAgentMatcher: the longest token of the catalogue wins
//   - addressRanges: those of the release until newer ones are fetched. When a fetch fails, the
//     last good ones stay. After 30 days they are stale and verify nobody
//   - reverseDNSVerifier: only with bots.verify.fcrdns. A name that is not known yet is looked
//     up later, and until then the ranges decide
//   - RobotsObserver: only with the monitoring, in proxy mode
//
// BotsState has what was fetched, so a reload does not lose it. A restart does.
package impl
