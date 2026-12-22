// Package crawlers applies the crawler policy of each website in the gate.
// The rules are contract/crawlers; this package compiles a policy into a table
// of one byte per catalogue bot id plus the impersonator switch.
//
// Architecture: feature layer (internal/feature). The request path reads one
// pointer, one map entry and one byte: no lock, no allocation. It also counts
// per website, bot and outcome what the rules did since the start.
//
// It is the module schild.crawlers (caddymodule). Service is the module in one
// config: the changes, and what it adds to the gate, the dashboard, the agent
// API and the group. CrawlersState outlives a reload: the policies in force and the
// counts. The state lives in schild.db under StoreKey.
//
// Who a client is it asks the module schild.bots. Without it the policies stay
// stored and block nothing.
//
// It never imports internal/app or another feature. See gateway/ARCHITECTURE.md.
package crawlers
