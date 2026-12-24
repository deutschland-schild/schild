package for_hot_path

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"

	hc "github.com/deutschland-schild/schild/contract/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// checkOfTest has policies that are in force without a database.
type checkOfTest struct {
	policies    map[string]*humancheck.StoredHumanCheckPolicy
	keys        humancheck.HumanCheckKeys
	counts      humancheck.HumanCheckCounters
	botCategory string // of every client
}

func newCheckOfTest(policies ...hc.Policy) *checkOfTest {
	c := &checkOfTest{policies: map[string]*humancheck.StoredHumanCheckPolicy{},
		keys: humancheck.HumanCheckKeys{Prefix: hc.NewPrefix(), ChallengeKey: make([]byte, hc.KeyLen), ClearanceKey: make([]byte, hc.KeyLen)}}
	for _, policy := range policies {
		c.policies[policy.Website] = &humancheck.StoredHumanCheckPolicy{Policy: policy}
	}
	return c
}

func (c *checkOfTest) InForce(website string) (*humancheck.StoredHumanCheckPolicy, *humancheck.HumanCheckKeys) {
	return c.policies[website], &c.keys
}

func (c *checkOfTest) VerifiedBotCategory(string, netip.Addr) string { return c.botCategory }

func (c *checkOfTest) Count(outcome humancheck.HumanCheckOutcome) {
	switch outcome {
	case humancheck.CountServed:
		c.counts.Served++
	case humancheck.CountPassed:
		c.counts.Passed++
	case humancheck.CountNoJS:
		c.counts.NoJS++
	case humancheck.CountInvalid:
		c.counts.Invalid++
	}
}

// TestPageOfTheCheck: what the hot path gets for a page view of a website that asks for
// the check, and what the website gets of the cookie.
func TestPageOfTheCheck(t *testing.T) {
	now, ip := time.Now(), netip.MustParseAddr("203.0.113.10")
	check := newCheckOfTest(hc.Policy{Website: "example.org", Mode: hc.ModeAlways})
	g := NewHumanCheckStage(check, NewSolutionLimiter())
	view := func() *http.Request {
		r := httptest.NewRequest("GET", "https://example.org/", nil)
		r.Header.Set("Accept", "text/html")
		return r
	}
	a := g.Answer(view(), asked(ip, now), false)
	if a.Outcome != hot_path.Answered || !slices.Equal(a.Sources, []string{"human_check:" + hc.ReasonAlways}) || a.Endpoint {
		t.Fatalf("a visitor who did not pass: %+v", a)
	}
	w := httptest.NewRecorder()
	if n := a.Write(w, view()); n != hc.StatusChallenge || w.Code != n || check.counts.Served != 1 {
		t.Errorf("the page: %d, written %d, counts %+v", n, w.Code, check.counts)
	}

	r := view()
	r.Header.Set("Cookie", "a=1; "+hc.CookieName+"="+hc.ClearanceValue(check.keys.ClearanceKey, "example.org", hc.ClearancePoW, hc.IPPrefix(ip), "", now.Add(time.Hour)))
	if a := g.Answer(r, asked(ip, now), false); a.Outcome != hot_path.GoesOn {
		t.Errorf("a visitor who passed gets %s", a.Sources)
	}
	if c := r.Header.Get("Cookie"); c != "a=1" {
		t.Errorf("the website gets the cookies %q, want a=1", c)
	}
	own := asked(ip, now)
	own.Allowlist.Level = decide.AllowNoBlock
	if a := g.Answer(view(), own, false); a.Outcome != hot_path.GoesOn {
		t.Errorf("an own IP gets %s", a.Sources)
	}
	for category, want := range map[string]hot_path.StageOutcome{"search_engine": hot_path.GoesOn, "ai_training": hot_path.Answered} {
		check.botCategory = category
		if a := g.Answer(view(), asked(ip, now), false); a.Outcome != want {
			t.Errorf("a verified bot of %s: %+v", category, a)
		}
	}
}

// With the mode findings, a rate limit that only observes asks for the check where many
// visitors share the address.
func TestOverObservedLimit(t *testing.T) {
	g := NewHumanCheckStage(newCheckOfTest(hc.Policy{Website: "example.org", Mode: hc.ModeFindings}), NewSolutionLimiter())
	for _, tc := range []struct {
		netClass string
		over     bool
		want     hot_path.StageOutcome
	}{{"cgnat", true, hot_path.Answered}, {"mobile", true, hot_path.Answered}, {"tor", true, hot_path.Answered}, {"cgnat", false, hot_path.GoesOn}, {"hosting", true, hot_path.GoesOn}} {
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
	check := newCheckOfTest()
	g, facts := NewHumanCheckStage(check, NewSolutionLimiter()), asked(netip.MustParseAddr("203.0.113.10"), time.Now())
	for path, want := range map[string]string{"/": "", check.keys.Prefix: "", check.keys.Prefix + "verify": "human_check:verify", check.keys.Prefix + "continue": "human_check:continue"} {
		got := ""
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
	g := NewHumanCheckStage(newCheckOfTest(), NewSolutionLimiter())
	r, facts := httptest.NewRequest("GET", "/", nil), asked(netip.MustParseAddr("203.0.113.10"), time.Now())
	if n := testing.AllocsPerRun(100, func() {
		if g.AnswerEndpoint(r, facts).Outcome != hot_path.GoesOn || g.Answer(r, facts, true).Outcome != hot_path.GoesOn {
			t.Fatal("answered")
		}
	}); n != 0 {
		t.Errorf("%v allocations", n)
	}
}
