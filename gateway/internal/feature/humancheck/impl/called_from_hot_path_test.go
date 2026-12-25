package impl

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/contract/decisions"
	hc "github.com/deutschland-schild/schild/contract/humancheck"
	"github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
)

// checkOfTest has policies that are in force without a database.
func checkOfTest(policies ...hc.Policy) *HumanCheckService {
	inForce := NewPersistentHumanCheckState(time.Now())
	for _, policy := range policies {
		inForce.Entries[policy.Website] = &humancheck.StoredHumanCheckPolicy{Policy: policy}
	}
	s := NewHumanCheckService(modules.SchildCore{}, NewHumanCheckState())
	s.PutInForce(inForce)
	return s
}

// everyoneIsBot verifies every client as a bot of a category.
type everyoneIsBot struct {
	bots.Bots
	category string
}

func (b everyoneIsBot) MatchUA(string) (id uint16, category int) {
	return 1, slices.Index(monitoring.BotCategories, b.category)
}

func (everyoneIsBot) Verify(uint16, netip.Addr) uint8 { return bots.BotVerified }

// TestPageOfTheCheck: what the hot path gets for a page view of a website that asks for
// the check, and what the website gets of the cookie.
func TestPageOfTheCheck(t *testing.T) {
	now, ip := time.Now(), netip.MustParseAddr("203.0.113.10")
	g := checkOfTest(hc.Policy{Website: "example.org", Mode: hc.ModeAlways})
	view := func() *http.Request {
		r := httptest.NewRequest("GET", "https://example.org/", nil)
		r.Header.Set("Accept", "text/html")
		r.Header.Set("User-Agent", "TestBrowser")
		return r
	}
	a := g.Answer(view(), asked(ip, now), false)
	if a.Outcome != hot_path.Answered || !slices.Equal(a.Sources, []decisions.Source{decisions.NewSource("human_check", hc.ReasonAlways)}) || a.Endpoint {
		t.Fatalf("a visitor who did not pass: %+v", a)
	}
	w := httptest.NewRecorder()
	if n := a.Write(w, view()); n != hc.StatusChallenge || w.Code != n || g.Counts().Served != 1 {
		t.Errorf("the page: %d, written %d, counts %+v", n, w.Code, g.Counts())
	}

	r := view()
	r.Header.Set("Cookie", "a=1; "+hc.CookieName+"="+hc.ClearanceValue(g.Current().ClearanceKey, "example.org", hc.ClearancePoW, hc.IPPrefix(ip), "TestBrowser", now.Add(time.Hour)))
	if a := g.Answer(r, asked(ip, now), false); a.Outcome != hot_path.GoesOn {
		t.Errorf("a visitor who passed gets %s", a.Sources)
	}
	if c := r.Header.Get("Cookie"); c != "a=1" {
		t.Errorf("the website gets the cookies %q, want a=1", c)
	}
	own := asked(ip, now)
	own.Allowlist.Level = allow.NoBlock
	if a := g.Answer(view(), own, false); a.Outcome != hot_path.GoesOn {
		t.Errorf("an own IP gets %s", a.Sources)
	}
	for category, want := range map[string]hot_path.StageOutcome{"search_engine": hot_path.GoesOn, "ai_training": hot_path.Answered} {
		g.bots = everyoneIsBot{category: category}
		if a := g.Answer(view(), asked(ip, now), false); a.Outcome != want {
			t.Errorf("a verified bot of %s: %+v", category, a)
		}
	}
}

// With the mode findings, a rate limit that only observes asks for the check where many
// visitors share the address.
func TestOverObservedLimit(t *testing.T) {
	g := checkOfTest(hc.Policy{Website: "example.org", Mode: hc.ModeFindings})
	for _, tc := range []struct {
		netClass netclass.Class
		over     bool
		want     hot_path.StageOutcome
	}{{netclass.CGNAT, true, hot_path.Answered}, {netclass.Mobile, true, hot_path.Answered}, {netclass.Tor, true, hot_path.Answered}, {netclass.CGNAT, false, hot_path.GoesOn}, {netclass.Hosting, true, hot_path.GoesOn}} {
		r := httptest.NewRequest("GET", "https://example.org/", nil)
		r.Header.Set("Accept", "text/html")
		facts := asked(netip.MustParseAddr("203.0.113.10"), time.Now())
		facts.Geo.NetClass = tc.netClass
		if a := g.Answer(r, facts, tc.over); a.Outcome != tc.want {
			t.Errorf("%s, over the limit %v: %+v", tc.netClass, tc.over, a)
		}
	}
}

func TestEndpoint(t *testing.T) {
	g, facts := checkOfTest(), asked(netip.MustParseAddr("203.0.113.10"), time.Now())
	for path, want := range map[string]decisions.Source{"/": {}, g.Current().Prefix: {}, g.Current().Prefix + "verify": decisions.NewSource("human_check", "verify"), g.Current().Prefix + "continue": decisions.NewSource("human_check", "continue")} {
		var got decisions.Source
		if a := g.AnswerEndpoint(httptest.NewRequest("POST", path, nil), facts); a.Outcome == hot_path.Answered {
			got = a.Sources[0]
			if !a.Endpoint {
				t.Errorf("%s is no endpoint", path)
			}
		}
		if got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}

// A website without a policy costs a request no allocation.
func TestNoPolicyAllocatesNothing(t *testing.T) {
	g := checkOfTest()
	r, facts := httptest.NewRequest("GET", "/", nil), asked(netip.MustParseAddr("203.0.113.10"), time.Now())
	if n := testing.AllocsPerRun(100, func() {
		if g.AnswerEndpoint(r, facts).Outcome != hot_path.GoesOn || g.Answer(r, facts, true).Outcome != hot_path.GoesOn {
			t.Fatal("answered")
		}
	}); n != 0 {
		t.Errorf("%v allocations", n)
	}
}
