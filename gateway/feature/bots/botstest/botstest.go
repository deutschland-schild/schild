// Package botstest is what the tests of others need of the known bots (CODING_GUIDELINES.md,
// section 8). TEST ONLY.
package botstest

import (
	"time"

	"github.com/deutschland-schild/schild/contract/bots"
	"github.com/deutschland-schild/schild/gateway/feature/bots/config"
	"github.com/deutschland-schild/schild/gateway/feature/bots/impl"
)

// BotsService is the service of the module.
type BotsService = impl.BotsService

// BotDetector tells which bot a user agent names, and whether the address belongs to it.
type BotDetector = impl.BotDetector

// NewBotDetector has the shipped catalogue.
func NewBotDetector(settings config.BotsConfig, now func() time.Time) (*BotDetector, error) {
	return impl.NewBotDetector(settings, now)
}

// NewBotDetectorFromCatalogue has another catalogue, which has to be checked already.
func NewBotDetectorFromCatalogue(catalogue *bots.Catalogue, settings config.BotsConfig, now func() time.Time) (*BotDetector, error) {
	return impl.NewBotDetectorFromCatalogue(catalogue, settings, now)
}

// SharedBotDetector is one detector for all tests. It never opens a connection.
func SharedBotDetector() *BotDetector {
	return impl.SharedBotDetector()
}

// VerificationNone is the verification of a client that names no bot.
const VerificationNone = impl.VerificationNone

// VerificationVerified is the verification of a bot that comes from its own address.
const VerificationVerified = impl.VerificationVerified

// VerificationMismatch is the verification of a client that names a bot and is none.
const VerificationMismatch = impl.VerificationMismatch

// VerificationName is the name of a verification in the contract.
func VerificationName(verification uint8) string {
	return impl.VerificationName(verification)
}
