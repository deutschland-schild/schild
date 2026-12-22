package impl

import (
	"net/netip"

	"github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/lib/uaclass"
)

// Bots is what the monitoring asks the bot catalogue for each request.
type Bots interface {
	modules.BotMatcher
	Settings() requests.VerificationSettings
}

// noBots stands in for the bot catalogue in a build without it. It names and
// verifies no bot.
type noBots struct{ uaclass.NoBots }

func (noBots) Category(uint16) int                     { return -1 }
func (noBots) Verify(uint16, netip.Addr) uint8         { return 0 }
func (noBots) Settings() requests.VerificationSettings { return requests.VerificationSettings{} }

// BotInfo is the bot classification of one request (FEAT-07), as
// record computes it for the counters and the request ring.
type BotInfo struct {
	// ID is the catalogue entry, 0 for none.
	ID uint16
	// Category is an index into contract/monitoring BotCategories: the
	// entry's category, else likely_automated or likely_browser.
	Category uint8
	// Verification is reqring.VerifNone for no entry, else VerifVerified,
	// VerifClaimed, VerifMismatch or VerifUnknownStale (index+1 into
	// contract/bots Verifications).
	Verification uint8
}

// UseBots sets the bot catalogue of the config that runs, nil for none. A
// request is classified and verified with one of them, the one before or b.
func (m *Monitor) UseBots(b Bots) {
	if b == nil {
		b = noBots{}
	}
	if m.rec.ua.Load().bots != b { // the cache holds ids of its catalogue
		m.rec.ua.Store(newUACache(b))
	}
}

// BotVerification reports whether claimed bots are verified (FEAT-11).
func (m *Monitor) BotVerification() bool {
	s := m.rec.ua.Load().bots.Settings()
	return s.Ranges || s.FCrDNS
}
