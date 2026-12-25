package impl

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

func TestMatch(t *testing.T) {
	now := time.Date(2026, 10, 26, 12, 0, 0, 0, time.UTC)
	l := NewAllowlistState()
	l.resolveHost = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.51.100.99")}, nil
	}
	errs := l.ReplaceEntries([]store.AllowEntry{
		{ID: "a", IP: "192.0.2.10", Label: "admin", Level: allowlist.AllowNoBlock, Expires: allow.Never},
		{ID: "b", CIDR: "203.0.113.0/24", Label: "office", Level: allowlist.AllowNoBlock, Expires: allow.ExpiresAt(time.Date(2026, 10, 27, 0, 0, 0, 0, time.UTC))},
		{ID: "c", IP: "203.0.113.5", Label: "monitor", Level: allowlist.AllowBypassWAF, Expires: allow.Never},
		{ID: "d", Host: "home.dyndns.example", Label: "home", Level: allowlist.AllowNoBlock, Expires: allow.Never},
		{ID: "e", IP: "2001:db8::1", Label: "expired", Level: allowlist.AllowNoBlock, Expires: allow.ExpiresAt(time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC))},
		{ID: "bad", IP: "nope", Label: "x", Level: allowlist.AllowNoBlock, Expires: allow.Never},
	})
	if len(errs) != 1 {
		t.Fatalf("errs %v", errs)
	}
	l.refreshDNS(context.Background())
	cases := map[string]string{
		"192.0.2.10":    allowlist.AllowNoBlock,
		"203.0.113.77":  allowlist.AllowNoBlock,
		"203.0.113.5":   allowlist.AllowBypassWAF,
		"198.51.100.99": allowlist.AllowNoBlock,
		"2001:db8::1":   "",
		"8.8.8.8":       "",
	}
	for ip, want := range cases {
		if got, _ := l.Match(netip.MustParseAddr(ip), now); got != want {
			t.Errorf("%s: got %q want %q", ip, got, want)
		}
	}
	if got, _ := l.Match(netip.MustParseAddr("203.0.113.77"), now.Add(24*time.Hour)); got != "" {
		t.Error("expired range still matches")
	}
}

// ReplaceEntries and refreshDNS run on different goroutines (allowlist reload, DNS
// ticker). A refresh replaces the resolved addresses, it never changes a map
// another goroutine may still read (go test -race).
func TestRefreshDNSWhileSet(t *testing.T) {
	l := NewAllowlistState()
	l.resolveHost = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.51.100.99")}, nil
	}
	entries := []store.AllowEntry{
		{ID: "a", Host: "home.dyndns.example", Label: "home", Level: allowlist.AllowNoBlock, Expires: allow.Never},
		{ID: "b", Host: "office.dyndns.example", Label: "office", Level: allowlist.AllowNoBlock, Expires: allow.Never},
	}
	l.ReplaceEntries(entries)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 2000; i++ {
			l.refreshDNS(context.Background())
		}
	}()
	for i := 0; i < 2000; i++ {
		l.ReplaceEntries(entries)
	}
	<-done
	l.ReplaceEntries(entries)
	if got, _ := l.Match(netip.MustParseAddr("198.51.100.99"), time.Now()); got != allowlist.AllowNoBlock {
		t.Fatalf("resolved host lost: %q", got)
	}
}
