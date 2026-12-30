package behaviour_engine

import (
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/netclass"
)

// The list of FEAT-10: blocks of the table and kept ones, each once, ended ones
// left out, newest first.
func TestRunningBlocks(t *testing.T) {
	e := NewEmptyEngine(Config{})
	now := time.Now()
	e.Now = func() time.Time { return now }
	put := func(ip string, since, until time.Duration, source decisions.Source) {
		key, _ := KeyOf(netip.MustParseAddr(ip))
		e.blocks.with(key, true, func(b *blockState) {
			*b = blockState{started: now.Add(since).UnixNano(), until: now.Add(until).UnixNano(), level: 1, source: source, incident: decisions.IncidentOfRecord("AAAA-" + ip[len(ip)-1:] + "BBB")}
		})
	}
	put("198.51.100.7", -10*time.Minute, 5*time.Minute, decisions.Behaviour("waf_repeat"))
	put("198.51.100.8", -time.Hour, -time.Minute, decisions.Behaviour("path_probing"))
	put("2001:db8:1:2::9", -time.Minute, time.Hour, decisions.Agent("tok_1"))
	// A kept block that is not in the table any more (after a restart).
	k6, _ := KeyOf(netip.MustParseAddr("203.0.113.5"))
	e.putLong(k6, longBlock{ab: events.ActiveBlock{ClientKey: "203.0.113.5", KeyBits: 32, Source: decisions.Behaviour("aggressive_crawl"), Level: 2, DurationS: 172800,
		Since: now.Add(-2 * time.Hour).UTC().Format(time.RFC3339), Incident: decisions.IncidentOfRecord("CCCC-DDDD"), NetClass: netclass.Hosting}, until: now.Add(46 * time.Hour).UnixNano()})
	got := e.RunningBlocks()
	if len(got) != 3 {
		t.Fatalf("%d blocks: %+v", len(got), got)
	}
	if got[0].Key.String() != "2001:db8:1:2::/64" || got[0].Source != decisions.Agent("tok_1") {
		t.Errorf("newest first: %+v", got[0])
	}
	if got[1].Key.String() != "198.51.100.7/32" || got[1].Source != decisions.Behaviour("waf_repeat") {
		t.Errorf("second: %+v", got[1])
	}
	if got[2].Source != decisions.Behaviour("aggressive_crawl") || !got[2].Persisted || got[2].Level != 2 || got[2].Incident != decisions.IncidentOfRecord("CCCC-DDDD") {
		t.Errorf("kept block: %+v", got[2])
	}
}
