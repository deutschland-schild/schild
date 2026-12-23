package core

import (
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
)

// SettingsLeft names the websites with settings that next does not have.
func (a *App) SettingsLeft(next *sites.View) []string { return a.settingsLeft(a.Sites.View(), next) }

// RunningModule returns the module of a gateway that has the type T.
func RunningModule[T any](t testing.TB, a *App) T {
	t.Helper()
	for _, m := range a.modules.Load().running {
		if m, ok := m.(T); ok {
			return m
		}
	}
	var none T
	t.Fatalf("the gateway runs no %T", none)
	return none
}
