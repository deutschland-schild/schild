// Package bots tells which bot a client says it is, and whether that is true:
//
//   - bots of the catalogue by their user agent (e.g. Googlebot, GPTBot), in categories such
//     as search_engine
//   - whether the address of the client belongs to that bot, by the address ranges its
//     operator publishes, or by its name in the DNS (off by default)
//   - which bots do not keep to the robots.txt of a website. This is only shown, not enforced
//
// The catalogue comes with the release. No request waits for the network.
package bots
