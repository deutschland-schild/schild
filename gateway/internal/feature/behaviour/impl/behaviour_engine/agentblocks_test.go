package behaviour_engine

import (
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
)

func TestLiftKeepsCountersAndLadder(t *testing.T) {
	e := NewEmptyEngine(Config{})
	now := time.Now()
	ip := netip.MustParseAddr("198.51.100.7")
	key, _ := KeyOf(ip)
	e.blocks.with(key, true, func(b *blockState) {
		*b = blockState{until: now.Add(time.Hour).UnixNano(), lastUntil: now.Add(time.Hour).UnixNano(), level: 3, source: decisions.Behaviour("waf_repeat"), incident: decisions.IncidentOfRecord("AAAA-BBBB")}
	})
	e.clients.with(key, true, func(*clientState) {})
	if !e.IncidentRunning(decisions.IncidentOfRecord("AAAA-BBBB")) || !e.LiftIncident(decisions.IncidentOfRecord("AAAA-BBBB")) {
		t.Fatal("not lifted")
	}
	if e.IncidentRunning(decisions.IncidentOfRecord("AAAA-BBBB")) || e.LiftIncident(decisions.IncidentOfRecord("AAAA-BBBB")) {
		t.Fatal("still running")
	}
	seen := false
	e.clients.with(key, false, func(c *clientState) { seen = c != nil })
	if !seen {
		t.Fatal("counters reset: that is Release, not a lift")
	}
	e.blocks.with(key, false, func(b *blockState) {
		if b == nil || b.level != 3 || b.lastUntil == 0 {
			t.Fatalf("ladder lost: %+v", b)
		}
	})
	if e.ReleasedSince(ip, now.Add(-time.Hour)) {
		t.Fatal("a lift is no release")
	}
}

func TestAgentBlockKeepsTheLadder(t *testing.T) {
	e := NewEmptyEngine(Config{})
	now := time.Now()
	ip := netip.MustParseAddr("198.51.100.7")
	key, _ := KeyOf(ip)
	e.blocks.with(key, true, func(b *blockState) {
		*b = blockState{until: now.Add(-time.Minute).UnixNano(), lastUntil: now.Add(-time.Minute).UnixNano(), level: 2, source: decisions.Behaviour("waf_repeat")}
	})
	if _, created := e.SetAgentBlock(behaviour.NewBlock{Client: ip, By: decisions.Agent("t1"), NetClass: netclass.Residential, Duration: time.Hour, Time: now}, decisions.IncidentOfRecord("AAAA-CCCC")); !created {
		t.Fatal("not created")
	}
	e.blocks.with(key, false, func(b *blockState) {
		if b.level != 1 || b.ladderLevel() != 2 {
			t.Fatalf("%+v", b)
		}
	})
	if _, created := e.SetAgentBlock(behaviour.NewBlock{Client: ip, By: decisions.Agent("t1"), Duration: 2 * time.Hour, Time: now}, decisions.IncidentOfRecord("AAAA-DDDD")); created {
		t.Fatal("a running block was replaced")
	}
	if run := e.RunningBlocks(); len(run) != 1 || !run[0].Source.IsAgent() {
		t.Fatalf("agent blocks %+v", run)
	}
}

func TestRestoreKeepsAgentBlocks(t *testing.T) {
	e := NewEmptyEngine(Config{})
	now := time.Now().UTC().Truncate(time.Second)
	ab := events.ActiveBlock{ClientKey: "203.0.113.5", KeyBits: 32, NetClass: netclass.Hosting, Source: decisions.Agent("tok-1"), Level: 1, DurationS: 200000,
		Since: now.Format(time.RFC3339), Until: now.Add(200000 * time.Second).Format(time.RFC3339), Incident: decisions.IncidentOfRecord("AAAA-EEEE")}
	if n, drop := e.RestoreBlocks([]events.ActiveBlock{ab}, nil); n != 1 || len(drop) != 0 {
		t.Fatalf("restored %d, dropped %v", n, drop)
	}
	bi, ok := e.ActiveBlock(netip.MustParseAddr("203.0.113.5"))
	if !ok || bi.Source != decisions.Agent("tok-1") {
		t.Fatalf("%+v", bi)
	}
	over := ab
	over.ClientKey, over.NetClass, over.Incident = "203.0.113.6", netclass.Residential, decisions.IncidentOfRecord("AAAA-FFFF")
	if n, drop := e.RestoreBlocks([]events.ActiveBlock{over}, nil); n != 0 || len(drop) != 1 {
		t.Fatalf("a residential 2-day block came back: %d %v", n, drop)
	}
}
