package core

import (
	"context"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// SettingsLeft names the websites with settings that next does not have.
func (gw *Gateway) SettingsLeft(next *modules.WebsitesOfConfig) []string {
	return gw.settingsLeft(gw.Websites(), next)
}

// RunningModule returns the module of a gateway that has the type T.
func RunningModule[T any](t testing.TB, gw *Gateway) T {
	t.Helper()
	for _, m := range gw.modules.Load().running {
		if m, ok := m.(T); ok {
			return m
		}
	}
	var none T
	t.Fatalf("the gateway runs no %T", none)
	return none
}

// StartLoop starts a background loop of the gateway itself.
func (gw *Gateway) StartLoop(name string, f func(context.Context)) {
	gw.loops.Start(gw.loopsCtx, name, f)
}
