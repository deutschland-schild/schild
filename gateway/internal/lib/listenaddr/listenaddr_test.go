package listenaddr

import "testing"

func TestLoopback(t *testing.T) {
	t.Parallel()
	for addr, want := range map[string]bool{
		"127.0.0.1:8788": true, "127.5.0.1:8788": true, "[::1]:8788": true, "localhost:8788": true,
		"0.0.0.0:8788": false, ":8788": false, "[::]:8788": false, "192.0.2.1:8788": false, "dash.example:8788": false, "nonsense": false,
	} {
		if got := Loopback(addr); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
}

func TestEveryInterface(t *testing.T) {
	t.Parallel()
	for addr, want := range map[string]bool{
		"0.0.0.0:8788": true, ":8788": true, "[::]:8788": true,
		"127.0.0.1:8788": false, "192.0.2.1:8788": false, "dash.example:8788": false, "nonsense": false,
	} {
		if got := EveryInterface(addr); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
}
