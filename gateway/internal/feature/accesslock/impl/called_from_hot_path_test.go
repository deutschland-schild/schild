package impl

import (
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock/impl/access_page"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

const site = "shop.example"

// locksOfTest are locks that are in force without a database, and tell nobody of logins.
func locksOfTest(inForce *PersistentAccessLockState) *AccessLockState {
	l := NewAccessLockState()
	inForce.Key = make([]byte, access.KeyLen)
	l.PutInForce(inForce)
	return l
}

func TestWebsiteDoesNotGetTheSessionCookie(t *testing.T) {
	now := time.Now()
	l := locksOfTest(&PersistentAccessLockState{Entries: map[string]*accesslock.StoredAccessProtection{
		site: {Protection: access.Protection{Website: site, Scope: access.ScopeSite, Password: true}, Epoch: 1}}})
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Cookie", "a=1; "+access.CookieName+"="+access.SessionValue(l.SessionKey(), site, 1, now.Add(time.Hour)))
	if a := l.AnswerLockedWebsite(r, hot_path.RequestFacts{Website: site, Client: netip.MustParseAddr("198.51.100.20"), Start: now}); a.Outcome != hot_path.GoesOn {
		t.Fatalf("a request with a session is answered: %s", a.Sources)
	}
	if c := r.Header.Get("Cookie"); c != "a=1" {
		t.Errorf("the website gets the cookies %q, want a=1", c)
	}
}

// The login form is closed in maintenance mode too, except from own networks.
func TestMaintenanceBeforeLogin(t *testing.T) {
	l := locksOfTest(&PersistentAccessLockState{
		Maintenance: map[string]*accesslock.StoredMaintenance{site: {}},
		Entries: map[string]*accesslock.StoredAccessProtection{
			site: {Protection: access.Protection{Website: site, Scope: access.ScopeSite, Password: true}, Epoch: 1}},
	})
	for own, want := range map[string]decisions.Source{"": decisions.NewSource("access", access.AnswerMaintenance), decide.AllowNoBlock: decisions.NewSource("access", "login")} {
		facts := hot_path.RequestFacts{Website: site, Allowlist: allowlist.OwnAddress{Level: own}, Start: time.Now()}
		a := l.AnswerLockedWebsite(httptest.NewRequest("POST", access_page.LoginPath, nil), facts)
		if a.Outcome != hot_path.Answered || !slices.Equal(a.Sources, []decisions.Source{want}) {
			t.Errorf("own network %q: %+v, want %s", own, a, want)
		}
	}
}

func TestStripCookie(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Add("Cookie", "a=1; "+access.CookieName+"=secret; b=2")
	r.Header.Add("Cookie", "c=3")
	stripSessionCookie(r)
	if got := r.Header.Values("Cookie"); len(got) != 1 || got[0] != "a=1; b=2; c=3" {
		t.Fatalf("%q", got)
	}
	r = httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Cookie", access.CookieName+"=secret")
	stripSessionCookie(r)
	if r.Header.Get("Cookie") != "" {
		t.Fatal("cookie kept")
	}
}

// A website without a lock costs a request no allocation.
func TestOpenWebsiteAllocatesNothing(t *testing.T) {
	l, r := NewAccessLockState(), httptest.NewRequest("GET", "/", nil)
	facts := hot_path.RequestFacts{Website: site, Client: netip.MustParseAddr("198.51.100.20"), Start: time.Now()}
	if n := testing.AllocsPerRun(100, func() {
		if l.AnswerLockedWebsite(r, facts).Outcome != hot_path.GoesOn {
			t.Fatal("answered")
		}
	}); n != 0 {
		t.Errorf("%v allocations", n)
	}
}
