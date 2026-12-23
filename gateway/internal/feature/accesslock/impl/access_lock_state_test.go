package impl

import (
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
)

const site = "shop.example"

func TestGuardTakesTheSessionCookieFromTheWebsite(t *testing.T) {
	l, now := NewAccessLockState(), time.Now()
	st := NewPersistentAccessLockState()
	st.Entries[site] = &accesslock.StoredAccessProtection{Protection: access.Protection{Website: site, Scope: access.ScopeSite, Password: true}, Epoch: 1}
	l.PutInForce(st)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Cookie", "a=1; "+access.CookieName+"="+access.SessionValue(st.Key, site, 1, now.Add(time.Hour)))
	if a := l.Guard(r, modules.GuardRequest{Website: site, Client: netip.MustParseAddr("198.51.100.20"), Time: now}); a != nil {
		t.Fatalf("a request with a session is answered: %s", a.Source)
	}
	if c := r.Header.Get("Cookie"); c != "a=1" {
		t.Errorf("the website gets the cookies %q, want a=1", c)
	}
}

// The login form is closed in maintenance mode too, except from own networks.
func TestGuardMaintenanceBeforeLogin(t *testing.T) {
	l := NewAccessLockState()
	st := NewPersistentAccessLockState()
	st.Maintenance = map[string]*accesslock.StoredMaintenance{site: {}}
	st.Entries[site] = &accesslock.StoredAccessProtection{Protection: access.Protection{Website: site, Scope: access.ScopeSite, Password: true}, Epoch: 1}
	l.PutInForce(st)
	for own, want := range map[bool]string{false: "access:" + access.AnswerMaintenance, true: "access:login"} {
		a := l.Guard(httptest.NewRequest("POST", LoginPath, nil), modules.GuardRequest{Website: site, Own: own, Time: time.Now()})
		if a == nil || a.Source != want {
			t.Errorf("own network %v: %+v, want %s", own, a, want)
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
