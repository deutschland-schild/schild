package accesslock

import (
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

const site = "shop.example"

func TestGuardTakesTheSessionCookieFromTheWebsite(t *testing.T) {
	l, now := New(), time.Now()
	st := NewPersistentAccessLockState()
	st.Entries[site] = &Entry{Protection: access.Protection{Website: site, Scope: access.ScopeSite, Password: true}, Epoch: 1}
	l.Store(st)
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
	l := New()
	st := NewPersistentAccessLockState()
	st.Maintenance = map[string]*Maintenance{site: {}}
	st.Entries[site] = &Entry{Protection: access.Protection{Website: site, Scope: access.ScopeSite, Password: true}, Epoch: 1}
	l.Store(st)
	for own, want := range map[bool]string{false: "access:" + access.AnswerMaintenance, true: "access:login"} {
		a := l.Guard(httptest.NewRequest("POST", LoginPath, nil), modules.GuardRequest{Website: site, Own: own, Time: time.Now()})
		if a == nil || a.Source != want {
			t.Errorf("own network %v: %+v, want %s", own, a, want)
		}
	}
}
