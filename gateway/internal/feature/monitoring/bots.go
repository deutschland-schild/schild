package monitoring

import (
	"bytes"
	"net/netip"

	"github.com/deutschland-schild/schild/contract/requests"
)

// Bots is what the monitoring asks the bot catalogue; modules.Bots describes the
// methods. It is asked for each request.
//
// TEMPORARY: once the monitoring is a module, it takes modules.Bots itself.
type Bots interface {
	MatchUA(userAgent string) (id uint16, category int)
	Category(id uint16) int
	Verify(id uint16, client netip.Addr) uint8
	Settings() requests.VerificationSettings
}

// noBots stands in for the bot catalogue in a build without it. It names and
// verifies no bot. A user agent that calls itself a bot is automated all the
// same: the visitor numbers must not count it as a browser.
type noBots struct{}

func (noBots) MatchUA(ua string) (uint16, int) {
	var buf [uaScan]byte
	if b := lowerUA(&buf, ua); bytes.HasPrefix(b, []byte("mozilla/")) && !saysBot(b) {
		return 0, botLikelyBrowser
	}
	return 0, botLikelyAutomated
}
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
	if m == nil {
		return
	}
	if b == nil {
		b = noBots{}
	}
	m.rec.ua.Store(newUACache(b))
}

// BotVerification reports whether claimed bots are verified (FEAT-11).
func (m *Monitor) BotVerification() bool {
	if m == nil {
		return false
	}
	s := m.rec.ua.Load().bots.Settings()
	return s.Ranges || s.FCrDNS
}

// ClassifyBot classifies one request the way record does (no counting).
// It does not allocate on a cache hit.
func (m *Monitor) ClassifyBot(ua string, client netip.Addr) BotInfo {
	known := m.rec.ua.Load()
	u := known.classify(ua)
	return BotInfo{ID: u.id, Category: uint8(u.bot), Verification: known.bots.Verify(u.id, client)}
}

// BotID returns the catalogue entry a User-Agent names (0: none) from the
// monitor's UA cache (FEAT-07: the gate asks before the request goes on; the
// record afterwards hits the same cache slot). It does not allocate.
func (m *Monitor) BotID(ua string) uint16 { return m.rec.ua.Load().classify(ua).id }
