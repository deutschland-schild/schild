// Package crawlers applies the crawler policy of each website in the gate.
// The rules are contract/crawlers; this package compiles a policy into a table
// of one byte per catalogue bot id plus the impersonator switch.
//
// Architecture: feature layer (internal/feature). The request path reads one
// pointer, one map entry and one byte: no lock, no allocation. It also counts
// per website, bot and outcome what the rules did since the start.
//
// The state lives in schild.db under StoreKey; the app loads it, changes it
// and swaps the compiled tables in with Set. It never imports internal/app or
// another feature. See gateway/ARCHITECTURE.md.
package crawlers
