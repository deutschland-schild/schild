//go:build !release

package group_blocks

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
)

// contracts/cluster.md, lifts: what a node knows of a release, how long and
// of how many clients.
func TestMemoryOfReleases(t *testing.T) {
	note, before, size := releaseMemory()
	at := time.Date(2026, 11, 29, 12, 0, 0, 500e6, time.UTC)
	const ip = "203.0.113.5"
	if before(ip, at.Add(-time.Minute), at) {
		t.Error("a client that was not released")
	}
	note(ip, at)
	for _, c := range []struct {
		since time.Duration // against the release
		now   time.Duration
		want  bool
		why   string
	}{
		{-time.Minute, time.Second, true, "a block of before"},
		{-time.Second, time.Second, true, "a block of the second before"},
		{0, time.Second, false, "a block of the same moment: it may have begun after the release"},
		{400 * time.Millisecond, time.Second, false, "since is in whole seconds: the same second stands"},
		{600 * time.Millisecond, time.Second, false, "the next second: a block set later stands"},
		{time.Minute, 2 * time.Minute, false, "a block set later"},
		{-time.Minute, 24*time.Hour - time.Second, true, "within 24 hours"},
		{-time.Minute, 24 * time.Hour, false, "after 24 hours the node knows nothing"},
	} {
		if got := before(ip, at.Add(c.since), at.Add(c.now)); got != c.want {
			t.Errorf("%s: %v, want %v", c.why, got, c.want)
		}
	}
	if before("203.0.113.6", at.Add(-time.Minute), at) {
		t.Error("another client")
	}
	// IPv6: the client is the /64.
	note("2001:db8::1", at)
	if !before("2001:db8::2", at.Add(-time.Minute), at.Add(time.Second)) {
		t.Error("an address of the same /64 is the same client")
	}
	// What is older than 24 hours goes with the next release.
	note("203.0.113.7", at.Add(25*time.Hour))
	if size() != 1 {
		t.Errorf("%d clients after 25 hours, want the new one alone", size())
	}
	// At most 4096 clients; the oldest goes first.
	note2, before2, size2 := releaseMemory()
	for i := 0; i < 4200; i++ {
		note2(fmt.Sprintf("10.%d.%d.1", i/250, i%250), at.Add(time.Duration(i)*time.Second))
	}
	now := at.Add(4200 * time.Second)
	if size2() != 4096 {
		t.Errorf("%d clients, want 4096", size2())
	}
	if before2("10.0.0.1", at.Add(-time.Minute), now) || !before2("10.16.199.1", at.Add(-time.Minute), now) {
		t.Error("the oldest release stays or the newest is gone")
	}
}

// releaseMemory is the memory of releases of a node, on its own.
func releaseMemory() (note func(ip string, at time.Time), before func(ip string, since, now time.Time) bool, size func() int) {
	s := newState(nil)
	key := func(ip string) behaviour_engine.Key {
		k, _ := behaviour_engine.KeyOf(netip.MustParseAddr(ip))
		return k
	}
	return func(ip string, at time.Time) { s.NoteReleasedAt(key(ip), at) },
		func(ip string, since, now time.Time) bool { return s.ReleasedBeforeAt(key(ip), since, now) },
		s.ReleasedCount
}
