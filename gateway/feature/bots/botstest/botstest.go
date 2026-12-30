// Package botstest is what the tests of others need of the known bots (CODING_GUIDELINES.md,
// section 8). TEST ONLY.
package botstest

import (
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/bots"
	"github.com/deutschland-schild/schild/gateway/feature/bots/config"
	"github.com/deutschland-schild/schild/gateway/feature/bots/internal"
)

// BotsService is the service of the module.
type BotsService = internal.BotsService

// BotDetector tells which bot a user agent names, and whether the address belongs to it.
type BotDetector = internal.BotDetector

// NewBotDetector has the shipped catalogue.
func NewBotDetector(settings config.BotsConfig, now func() time.Time) (*BotDetector, error) {
	return internal.NewBotDetector(settings, now)
}

// NewBotDetectorFromCatalogue has another catalogue, which has to be checked already.
func NewBotDetectorFromCatalogue(catalogue *bots.Catalogue, settings config.BotsConfig, now func() time.Time) (*BotDetector, error) {
	return internal.NewBotDetectorFromCatalogue(catalogue, settings, now)
}

// SharedBotDetector is one detector for all tests. It never opens a connection.
func SharedBotDetector() *BotDetector {
	return internal.SharedBotDetector()
}

// VerificationNone is the verification of a client that names no bot.
const VerificationNone = internal.VerificationNone

// VerificationVerified is the verification of a bot that comes from its own address.
const VerificationVerified = internal.VerificationVerified

// VerificationMismatch is the verification of a client that names a bot and is none.
const VerificationMismatch = internal.VerificationMismatch

// VerificationName is the name of a verification in the contract.
func VerificationName(verification uint8) string {
	return internal.VerificationName(verification)
}

// StopClockAtShippedRanges has every gateway of the test binary take the shipped address ranges
// for one day old. They count for 30 days, and a test may not depend on the day it runs. Call
// it before the first gateway starts; it holds until the binary ends.
var StopClockAtShippedRanges = sync.OnceFunc(func() {
	now := time.Now()
	for _, r := range SharedBotDetector().Ranges() {
		if at, err := time.Parse(time.RFC3339, r.FetchedAt); err == nil && at.Before(now) {
			now = at
		}
	}
	now = now.Add(24 * time.Hour)
	internal.Now = func() time.Time { return now }
})
