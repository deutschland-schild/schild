//go:build !release

package app

import "testing"

// DrawExceptionID makes every gateway of the test draw the id at offset d
// of the range for a new rule exception.
func DrawExceptionID(t *testing.T, d int) {
	t.Helper()
	old := pickExceptionID
	pickExceptionID = func(int) int { return d }
	t.Cleanup(func() { pickExceptionID = old })
}
