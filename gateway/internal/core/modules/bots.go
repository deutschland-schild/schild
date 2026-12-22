package modules

import (
	"net/netip"

	"github.com/deutschland-schild/schild/contract/bots"
	"github.com/deutschland-schild/schild/contract/requests"
)

// What the bot catalogue and those that ask it know of each other: the gate,
// crawler control, the monitoring and the pages about bots.

// Bots is the module with the bot catalogue. A bot has a small number as its id
// in memory. It comes from the catalogue: keep none longer than the Bots that
// gave it.
type Bots interface {
	BotMatcher
	BotDirectory
}

// BotMatcher tells who a client claims to be and whether that is true. It is
// asked for each request: it allocates nothing and waits for nothing.
type BotMatcher interface {
	// MatchUA returns the id of the bot a User-Agent names, 0 for none, and its
	// category as an index into contract/monitoring BotCategories. Without a bot
	// that is likely_automated or likely_browser.
	MatchUA(userAgent string) (id uint16, category int)
	// Category is the category MatchUA returns with id, -1 for an unknown one.
	Category(id uint16) int
	// Verify tells whether a client that names the bot id is that bot, by its
	// address: BotVerified and so on.
	Verify(id uint16, client netip.Addr) uint8
}

// What Verify returns: BotNone for no bot, otherwise 1 + the index into
// contract/bots Verifications.
const (
	BotNone uint8 = iota
	BotVerified
	BotClaimed
	BotMismatch // somebody else pretends to be the bot
	BotUnknownStale
)

// BotDirectory is what the pages show of the catalogue, of its verification and
// of the robots.txt of the websites.
type BotDirectory interface {
	// BotID returns the id of the bot with a name in the catalogue
	// ("googlebot"), BotName the way back: "" for an unknown id.
	BotID(name string) (id uint16, ok bool)
	BotName(id uint16) string
	// Bot returns the entry of an id, nil for an unknown one. The ids are
	// 1 to NumBots.
	Bot(id uint16) *bots.Bot
	NumBots() int
	CatalogueVersion() string
	// Ranges are the published address ranges in use, Settings the switches.
	Ranges() []requests.RangeInfo
	Settings() requests.VerificationSettings
	// RobotsFetched reports whether the robots.txt of a website is known,
	// RobotsDisallowed whether it asks the bot not to read path.
	RobotsFetched(website string) bool
	RobotsDisallowed(website string, bot uint16, path string) bool
}
