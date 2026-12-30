package internal

import (
	"net/netip"

	"github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/gateway/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/lib/uaclass"
)

// BotCatalogue is what the monitoring asks the bot catalogue for each request.
type BotCatalogue interface {
	bots.BotMatcher
	Settings() requests.VerificationSettings
}

// noBotCatalogue stands in for the bot catalogue in a build without it. It names and
// verifies no bot.
type noBotCatalogue struct{ uaclass.NoBots }

func (noBotCatalogue) Category(uint16) int             { return -1 }
func (noBotCatalogue) Verify(uint16, netip.Addr) uint8 { return 0 }
func (noBotCatalogue) Settings() requests.VerificationSettings {
	return requests.VerificationSettings{}
}

// botClassification is the bot classification of one request (FEAT-07), as
// record computes it for the counters and the request ring.
type botClassification struct {
	// ID is the catalogue entry, 0 for none.
	ID uint16
	// Category is an index into contract/monitoring BotCategories: the
	// entry's category, else likely_automated or likely_browser.
	Category uint8
	// Verification is reqring.VerificationNone for no entry, else VerificationVerified,
	// VerificationClaimed, VerificationMismatch or VerificationUnknownStale (index+1 into
	// contract/bots Verifications).
	Verification uint8
}

// UseBots sets the bot catalogue of the config that runs, nil for none. A
// request is classified and verified with one of them, the one before or b.
func (m *Monitor) UseBots(b BotCatalogue) {
	if b == nil {
		b = noBotCatalogue{}
	}
	if m.recorder.userAgents.Load().bots != b { // the cache holds ids of its catalogue
		m.recorder.userAgents.Store(newUserAgentCache(b))
	}
}

// BotVerification reports whether claimed bots are verified (FEAT-11).
func (m *Monitor) BotVerification() bool {
	s := m.recorder.userAgents.Load().bots.Settings()
	return s.Ranges || s.FCrDNS
}

var _ BotCatalogue = noBotCatalogue{}
