package own_listener

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
)

const inUse = "address already in use"

// anotherProcess listens on addr as a second gateway of the same user does: with
// SO_REUSEPORT, and unknown to Listen.
func anotherProcess(t *testing.T, addr string) net.Listener {
	t.Helper()
	na, err := caddy.ParseNetworkAddress(addr)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := na.Listen(context.Background(), 0, net.ListenConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.(net.Listener).Close() })
	return ln.(net.Listener)
}

// An address belongs to one process, and in it to any number of configs.
func TestListen(t *testing.T) {
	addr := testport.Free(t)
	_, port, _ := net.SplitHostPort(addr)
	other := anotherProcess(t, addr)
	if ln, err := Listen(addr); err == nil || !strings.Contains(err.Error(), inUse) {
		t.Fatalf("an address of another process: %v %v", ln, err)
	}
	_ = other.Close()

	old, err := Listen(addr)
	if err != nil {
		t.Fatal(err)
	}
	for _, again := range []string{addr, "localhost:" + port, "0.0.0.0:" + port, addr} {
		next, err := Listen(again)
		if err != nil {
			t.Fatalf("%s during a reload: %v", again, err)
		}
		// StopServer closes twice: the listener, then its server.
		_ = old.Close()
		_ = old.Close()
		old = next
		if n := caddy.ListenerUsage("tcp", again); n != 1 {
			t.Errorf("Caddy counts %d listeners on %s, want 1", n, again)
		}
	}
	_ = old.Close()
	anotherProcess(t, addr)
	if _, err := Listen(addr); err == nil {
		t.Error("a closed listener still counts as one of this process")
	}
}
