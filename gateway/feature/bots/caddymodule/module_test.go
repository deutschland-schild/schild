package caddymodule

import (
	"io"
	"log/slog"
	"testing"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/bots"
	"github.com/deutschland-schild/schild/gateway/feature/bots/internal"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
)

// Two configs at the same time, as during a reload, share what the gateway
// learned over the network; when the last one is gone, so is that.
func TestLearnedLivesAsLongAsAConfig(t *testing.T) {
	core := modules.SchildCore{Gateway: new(modules.GatewayIdentity), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	load := func() (end func(), state *internal.BotsState) {
		t.Helper()
		c, end := test_config.New(t, core)
		s, err := new(BotsServiceFactory).Build(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		return end, s.(*internal.BotsService).State()
	}
	endFirst, a := load()
	endSecond, b := load()
	if a != b {
		t.Error("a second config has to learn everything again")
	}
	endFirst()
	endThird, c := load()
	if c != b {
		t.Error("what is learned left with the first config")
	}
	endSecond()
	endThird()
	endFourth, d := load()
	defer endFourth()
	if d == a {
		t.Error("what is learned outlived the last config")
	}
}

// The catalogue and its contract number the results of Verify alike.
func TestSameVerification(t *testing.T) {
	for own, contract := range map[uint8]uint8{internal.VerificationNone: bots.BotNone, internal.VerificationVerified: bots.BotVerified, internal.VerificationClaimed: bots.BotClaimed,
		internal.VerificationMismatch: bots.BotMismatch, internal.VerificationUnknownStale: bots.BotUnknownStale} {
		if own != contract {
			t.Errorf("%s is %d, and %d in core/modules", internal.VerificationName(own), own, contract)
		}
	}
}
