package impl

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	hc "github.com/deutschland-schild/schild/contract/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
)

// TestChallenge: what the gate gets for a page view of a website that asks for
// the check, and what the website gets of the cookie.
func TestChallenge(t *testing.T) {
	g, now, ip := NewHumanCheckState(), time.Now(), netip.MustParseAddr("203.0.113.10")
	st := g.Current().clone()
	st.Entries["example.org"] = &humancheck.StoredHumanCheckPolicy{Policy: hc.Policy{Website: "example.org", Mode: hc.ModeAlways}}
	g.PutInForce(st)
	view := func() *http.Request {
		r := httptest.NewRequest("GET", "https://example.org/", nil)
		r.Header.Set("Accept", "text/html")
		return r
	}
	a := g.Challenge(view(), asked(ip, now))
	if a == nil || a.Source != "human_check:"+hc.ReasonAlways || a.Endpoint {
		t.Fatalf("a visitor who did not pass: %+v", a)
	}
	w := httptest.NewRecorder()
	if n := a.Write(w, view()); n != hc.StatusChallenge || w.Code != n || g.Counts().Served != 1 {
		t.Errorf("the page: %d, written %d, counts %+v", n, w.Code, g.Counts())
	}

	r := view()
	r.Header.Set("Cookie", "a=1; "+hc.CookieName+"="+hc.ClearanceValue(st.ClearanceKey, "example.org", hc.ClearancePoW, hc.IPPrefix(ip), "", now.Add(time.Hour)))
	if a := g.Challenge(r, asked(ip, now)); a != nil {
		t.Errorf("a visitor who passed gets %s", a.Source)
	}
	if c := r.Header.Get("Cookie"); c != "a=1" {
		t.Errorf("the website gets the cookies %q, want a=1", c)
	}
	own := asked(ip, now)
	own.Own = true
	if a := g.Challenge(view(), own); a != nil {
		t.Errorf("an own IP gets %s", a.Source)
	}
}

func TestEndpoint(t *testing.T) {
	g := NewHumanCheckState()
	q := asked(netip.MustParseAddr("203.0.113.10"), time.Now()).GuardRequest
	for path, want := range map[string]string{"/": "", g.Current().Prefix: "", g.Current().Prefix + "verify": "human_check:verify", g.Current().Prefix + "continue": "human_check:continue"} {
		got := ""
		if a := g.Endpoint(httptest.NewRequest("POST", path, nil), q); a != nil {
			got = a.Source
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
	var g humancheck.HumanCheck = NewHumanCheckState()
	r, q := httptest.NewRequest("GET", "/", nil), asked(netip.MustParseAddr("203.0.113.10"), time.Now())
	if n := testing.AllocsPerRun(100, func() {
		if g.Endpoint(r, q.GuardRequest) != nil || g.Challenge(r, q) != nil {
			t.Fatal("answered")
		}
	}); n != 0 {
		t.Errorf("%v allocations", n)
	}
}
