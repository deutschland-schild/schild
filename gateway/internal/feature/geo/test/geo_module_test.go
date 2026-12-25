//go:build !release

package test

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	agentapi "github.com/deutschland-schild/schild/gateway/internal/feature/agentapi/impl"
	dashboard "github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	geo "github.com/deutschland-schild/schild/gateway/internal/feature/geo/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// blockedFrom is the country of the last blocked request of a gateway.
func blockedFrom(t *testing.T, st *store.Store) string {
	t.Helper()
	rows, _, err := stored_events.ListEvents(t.Context(), st, stored_events.EventFilter{Outcome: "blocked"}, 0, 1)
	if err != nil || len(rows) != 1 {
		t.Fatalf("blocked events: %v %d", err, len(rows))
	}
	return rows[0].Country
}

// connsFrom is a listener with left connections of one client.
type connsFrom struct {
	net.Listener
	ip   net.IP
	left int
}

type connFrom struct {
	net.Conn
	addr net.Addr
}

func (c connFrom) RemoteAddr() net.Addr { return c.addr }

func (connFrom) Close() error { return nil }

func (l *connsFrom) Accept() (net.Conn, error) {
	if l.left == 0 {
		return nil, net.ErrClosed
	}
	l.left--
	return connFrom{addr: &net.TCPAddr{IP: l.ip, Port: 1024 + l.left}}, nil
}

// TestReloadTakesAnotherGeoDatabase (RFC-0153): a reload takes over geo, and
// everybody who asks for an address or for the database asks the new one: the
// gate, the dashboard and the limits.
func TestReloadTakesAnotherGeoDatabase(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: apptest.TwoWebsites})
	_, port, _ := strings.Cut(h.IngressAddr, ":")
	attack := func() string {
		t.Helper()
		if code, _ := apptest.GetHost(t, "http://"+h.IngressAddr+"/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "a.example:"+port); code != http.StatusForbidden {
			t.Fatalf("attack: %d", code)
		}
		h.Flush()
		return blockedFrom(t, apptest.DatabaseOf(h.Gateway))
	}
	if got := attack(); got != "ZZ" {
		t.Fatalf("country of 127.0.0.1 %q, want none", got)
	}
	before := apptest.ModuleOf[*geo.GeoService](h.Gateway)
	hosting := apptest.MustAddr("203.0.113.5")
	if got := apptest.ModuleOf[*dashboard.DashboardService](h.Gateway).GeoOf(hosting); got.NetClass != netclass.Hosting || apptest.HotPathOf(h.Gateway).NetClass(hosting) != netclass.Hosting {
		t.Fatalf("geo of %s: %+v", hosting, got)
	}

	// The other database knows the loopback address and nothing else.
	saved := geo.FixtureEntries
	geo.FixtureEntries = []geo.FixtureEntry{{CIDR: "127.0.0.0/8", Country: "FR", ASOrg: "Example (TEST ONLY)", NetClass: netclass.Mobile, ASN: 64499}}
	other := filepath.Join(h.Dir, "other", "geo.mmdb")
	err := geo.WriteFixture(other)
	geo.FixtureEntries = saved
	if err != nil {
		t.Fatal(err)
	}
	h.ModuleSettings["geo"] = fmt.Sprintf(`{"db_path": %q}`, other)
	if _, err := h.Reload(); err != nil {
		t.Fatal(err)
	}
	if got := attack(); got != "FR" {
		t.Errorf("country after the reload %q, want FR", got)
	}
	local := apptest.MustAddr("127.0.0.1")
	if got := apptest.ModuleOf[*dashboard.DashboardService](h.Gateway).GeoOf(local); got.Country != "FR" || got.ASN != 64499 || apptest.HotPathOf(h.Gateway).NetClass(local) != netclass.Mobile || apptest.HotPathOf(h.Gateway).NetClass(hosting) != netclass.Unknown {
		t.Errorf("the app asks the old database: %+v", got)
	}
	if got := h.Module[*agentapi.AgentAPIService]().Blocks.NetClass(local); got != netclass.Mobile {
		t.Errorf("net class of the agent API %q", got)
	}
	// Many people share a mobile address, so it may open more connections.
	perClient := bodylimit.DefaultMaxConnsPerClient
	ln := apptest.HotPathOf(h.Gateway).Connections().Listen(&connsFrom{ip: net.IPv4(127, 9, 9, 9), left: perClient + 1}, false)
	opened := apptest.HotPathOf(h.Gateway).Connections().Open()
	for {
		c, err := ln.Accept()
		if err != nil {
			break
		}
		defer c.Close()
	}
	if got := apptest.HotPathOf(h.Gateway).Connections().Open() - opened; got != perClient+1 {
		t.Errorf("%d connections of a mobile address, want %d", got, perClient+1)
	}
	// A request that began before the reload still holds the old instance.
	if got := before.Lookup(hosting); got.Country != "NL" {
		t.Errorf("the old instance: %+v", got)
	}
	// The overview describes the database that runs.
	if err := os.Remove(other); err != nil {
		t.Fatal(err)
	}
	if ov := apptest.ModuleOf[*dashboard.DashboardService](h.Gateway).Overview(t.Context()); ov.GeoDB == nil || ov.GeoDB.Source == "" {
		t.Fatalf("overview: %+v", ov.GeoDB)
	}
	if _, err := h.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, bundled := geo.FindDatabaseFile(other); bundled {
		t.Skip("a bundled geo database is installed on this machine")
	}
	if ov := apptest.ModuleOf[*dashboard.DashboardService](h.Gateway).Overview(t.Context()); ov.GeoDB != nil {
		t.Errorf("overview without a database: %+v", ov.GeoDB)
	}
}

// TestGatewayWithoutGeo: a build without the module protects the websites. An
// address is unknown, and the overview says the same as without a database.
func TestGatewayWithoutGeo(t *testing.T) {
	h := apptest.New(t, apptest.Options{})
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	gw, err := core.NewGateway(t.Context(), h.CoreOptions(apptest.NeededModules(t)))
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Stop()
	if err := gw.Start(); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", nil)
	r.RemoteAddr = "203.0.113.5:1234"
	apptest.GateOf(gw).Handler(http.NotFoundHandler()).ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("attack: %d", w.Code)
	}
	apptest.EventsOf(gw).Flush(t.Context())
	if got := blockedFrom(t, apptest.DatabaseOf(gw)); got != "ZZ" {
		t.Errorf("country %q, want ZZ", got)
	}
	if got := apptest.ModuleOf[*dashboard.DashboardService](gw).GeoOf(apptest.MustAddr("203.0.113.5")); got.Country != "ZZ" || got.NetClass != netclass.Unknown || apptest.HotPathOf(gw).NetClass(apptest.MustAddr("203.0.113.5")) != netclass.Unknown {
		t.Errorf("geo of an address: %+v", got)
	}
	ov := apptest.ModuleOf[*dashboard.DashboardService](gw).Overview(t.Context())
	var codes []string
	for _, reason := range ov.Baseline.Reasons {
		codes = append(codes, reason.Code)
	}
	if ov.GeoDB != nil || !slices.Contains(codes, "geo_db_old") {
		t.Errorf("overview: %+v, reasons %v", ov.GeoDB, codes)
	}
}
