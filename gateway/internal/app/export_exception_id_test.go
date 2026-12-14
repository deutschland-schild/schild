//go:build !release

package app

import (
	"context"
	"testing"
)

// DrawExceptionID makes every gateway of the test derive the id at offset
// d of the range for every new rule exception, whatever it is: the case of
// two different exceptions with the same id, which the real derivation
// gives in one of 100000 cases. An id that is taken goes on to d+1, d+2, ...
func DrawExceptionID(t *testing.T, d int) {
	t.Helper()
	old := exceptionIDAt
	exceptionIDAt = func(_ []byte, try int) int { return d + try }
	t.Cleanup(func() { exceptionIDAt = old })
}

// HoldRuleExceptionSync stops the sync of the shared things of this gateway:
// what is set on it stays on it, and it takes nothing from the group. The
// release hands its rule exceptions to the group first and takes what the
// group holds after that. Two gateways held at once and released one after
// the other have both committed and both published before either hears of
// the other.
func (a *App) HoldRuleExceptionSync() (release func()) {
	a.sharedMu.Lock()
	return func() {
		for _, t := range a.shared {
			if t.id == ruleExceptionsKey {
				a.syncThing(context.Background(), t, true)
			}
		}
		a.sharedMu.Unlock()
	}
}
