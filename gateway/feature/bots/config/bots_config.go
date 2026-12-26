// Package config is what an operator can set for the bot catalogue: the JSON of the Caddy
// module schild.bots, its defaults and its checks. It imports nothing of the feature.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package config

// BotsConfig says how a bot that names itself is verified (MVP-22, D35). It only watches:
// what is blocked says the crawler control. In the Caddyfile it is the
// block bots of the global option schild, in Caddy's JSON
//
//	apps.schild.modules.bots
//
// A change needs a reload.
type BotsConfig struct {
	Verify VerifyConfig `json:"verify"`
	// RangesFetch fetches the published address ranges from the operators of the bots once
	// a day. No data of clients is sent. Without it the ranges come with a release only, and
	// after 30 days no bot is checked against them (D67). Default true.
	RangesFetch *bool `json:"ranges_fetch"`
	// RobotsUpstream is the URL of the one application behind this gateway. Schild fetches
	// the robots.txt of each website from there once an hour, for the page of the crawlers.
	// Empty: nothing is fetched. With several backends there is no one to ask.
	RobotsUpstream string `json:"robots_upstream"`
}

// VerifyConfig switches the checks of the address of a client that names a bot.
type VerifyConfig struct {
	// Ranges looks the address up in the published ranges, which are here already.
	Ranges *bool `json:"ranges"` // default true
	// FCrDNS asks the DNS for the name of the address and back. Off by default, because the
	// resolver learns the addresses of clients.
	FCrDNS *bool `json:"fcrdns"` // default false
}

// RangesOn reports whether addresses are looked up in the published ranges.
func (b *BotsConfig) RangesOn() bool { return b.Verify.Ranges == nil || *b.Verify.Ranges }

// FCrDNSOn reports whether addresses are sent to the resolver.
func (b *BotsConfig) FCrDNSOn() bool { return b.Verify.FCrDNS != nil && *b.Verify.FCrDNS }

// FetchOn reports whether ranges are fetched from the operators of the bots.
func (b *BotsConfig) FetchOn() bool { return b.RangesFetch == nil || *b.RangesFetch }

// SetDefaults fills in what is not set.
func (b *BotsConfig) SetDefaults() {
	ranges, fcrdns, fetch := b.RangesOn(), b.FCrDNSOn(), b.FetchOn()
	b.Verify.Ranges, b.Verify.FCrDNS, b.RangesFetch = &ranges, &fcrdns, &fetch
}

// Check has nothing to refuse: every setting is a switch, and Caddy refuses unknown keys
// and values of another type.
func (*BotsConfig) Check() error { return nil }
