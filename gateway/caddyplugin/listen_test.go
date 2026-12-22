//go:build !release

package caddyplugin

import (
	"context"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
)

const inUse = "address already in use"

// anotherProcess listens on addr as a second gateway of the same user does: with
// SO_REUSEPORT, and unknown to listen.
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
	if ln, err := listen(addr); err == nil || !strings.Contains(err.Error(), inUse) {
		t.Fatalf("an address of another process: %v %v", ln, err)
	}
	_ = other.Close()

	old, err := listen(addr)
	if err != nil {
		t.Fatal(err)
	}
	for _, again := range []string{addr, "localhost:" + port, "0.0.0.0:" + port, addr} {
		next, err := listen(again)
		if err != nil {
			t.Fatalf("%s during a reload: %v", again, err)
		}
		// modules.StopServer closes twice: the listener, then its server.
		_ = old.Close()
		_ = old.Close()
		old = next
		if n := caddy.ListenerUsage("tcp", again); n != 1 {
			t.Errorf("Caddy counts %d listeners on %s, want 1", n, again)
		}
	}
	_ = old.Close()
	anotherProcess(t, addr)
	if _, err := listen(addr); err == nil {
		t.Error("a closed listener still counts as one of this process")
	}
}

// The dashboard refuses a start and a reload to a port another process has, and
// its own port is no hindrance to a reload.
func TestPortOfAnotherProcess(t *testing.T) {
	s := writeIngress(t, "a.example.test")
	body, err := os.ReadFile(s.yaml)
	if err != nil {
		t.Fatal(err)
	}
	yaml := string(body)
	_, rest, _ := strings.Cut(yaml, `dashboard: "`)
	addr, _, _ := strings.Cut(rest, `"`)
	taken := testport.Free(t)
	anotherProcess(t, taken)
	moved := strings.Replace(yaml, addr, taken, 1)

	s.write(s.yaml, moved)
	if err := s.reload(); err == nil || !strings.Contains(err.Error(), "dashboard listener "+taken) || !strings.Contains(err.Error(), inUse) {
		t.Fatalf("a start on the port of another process: %v", err)
	}
	s.write(s.yaml, yaml)
	s.start(s.dir)
	for i := range 3 {
		s.write(s.yaml, yaml+"waiting_page: {enabled: "+[]string{"false", "true"}[i%2]+"}\n")
		if err := s.reload(); err != nil {
			t.Fatalf("reload %d with the same addresses: %v", i+1, err)
		}
	}
	s.write(s.yaml, moved)
	if err := s.reload(); err == nil || !strings.Contains(err.Error(), inUse) {
		t.Fatalf("a reload to the port of another process: %v", err)
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 5 * time.Second}
	resp, err := client.Get("http://" + addr + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("the dashboard that ran: %v %v", resp, err)
	}
	_ = resp.Body.Close()
}
