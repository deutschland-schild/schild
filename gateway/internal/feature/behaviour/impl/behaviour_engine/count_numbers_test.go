package behaviour_engine

import (
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/netclass"
)

// TestCountsStayWithTheirLimit: a limit that comes in front of others or goes away moves no
// count to another limit.
func TestCountsStayWithTheirLimit(t *testing.T) {
	limit := func(id, route string) config.RateLimit {
		return config.RateLimit{ID: id, Route: route, Limit: 1, Per: config.PeriodOf(time.Hour), Burst: 1, Mode: config.BehaviourBlock}
	}
	for name, tc := range map[string]struct{ before, after []config.RateLimit }{
		"with ids":    {[]config.RateLimit{limit("a", "/a"), limit("b", "/b")}, []config.RateLimit{limit("new", "/new"), limit("b", "/b")}},
		"without ids": {[]config.RateLimit{limit("config-1", "/a"), limit("config-2", "/b")}, []config.RateLimit{limit("config-1", "/b"), limit("config-2", "/new")}},
	} {
		t.Run(name, func(t *testing.T) {
			b := modes(nil)
			b.RateLimits = tc.before
			e, _, c := newEngine(b)
			exceeded := func(path string) bool {
				r := req(c, "203.0.113.5", netclass.Hosting, "GET", path)
				key, bits := KeyOf(r.IP)
				return e.observeLimits(r, key, bits, true).Stops()
			}
			if exceeded("/a") || exceeded("/b") {
				t.Fatal("the first request is over the limit")
			}
			b.RateLimits = tc.after
			e.SetConfig(Config{Behaviour: b, InstalledAt: installedLongAgo})
			if exceeded("/new") {
				t.Error("the new limit has the count of another one")
			}
			if !exceeded("/b") {
				t.Error("the limit lost its count")
			}
		})
	}
}

// TestEqualLimitsCountForThemselves: two limits without an id that say the same take one token
// each of their own.
func TestEqualLimitsCountForThemselves(t *testing.T) {
	limits := []*Limit{{RateLimit: config.RateLimit{ID: "config-1", Route: "/a"}}, {RateLimit: config.RateLimit{ID: "config-2", Route: "/a"}}}
	new(countNumbers).number(limits)
	if limits[0].count == limits[1].count {
		t.Error("both have the same number")
	}
}
