package app

import "testing"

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
