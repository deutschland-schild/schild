package config_defaults

import "testing"

func TestSetIfZero(t *testing.T) {
	t.Parallel()
	days, mode := 0, "observe"
	SetIfZero(&days, 14)
	SetIfZero(&mode, "enforce")
	if days != 14 || mode != "observe" {
		t.Fatalf("days %d, mode %q: want the default only where nothing was set", days, mode)
	}
}
