//go:build !release

package core_test

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	agentapi "github.com/deutschland-schild/schild/gateway/internal/feature/agentapi/impl"
	dashboard "github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl"
	geo "github.com/deutschland-schild/schild/gateway/internal/feature/geo/impl"
)

// blockedFrom is the country of the last blocked request of a gateway.
func blockedFrom(t *testing.T, st *store.Store) string {
	t.Helper()
	rows, _, err := st.ListEvents(t.Context(), store.EventFilter{Outcome: "blocked"}, 0, 1)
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
func (connFrom) Close() error           { return nil }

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
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: twoWebsites})
	_, port, _ := strings.Cut(h.IngressAddr, ":")
	attack := func() string {
		t.Helper()
		if code, _ := getHost(t, "http://"+h.IngressAddr+"/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "a.example:"+port); code != http.StatusForbidden {
			t.Fatalf("attack: %d", code)
		}
		h.Flush()
		return blockedFrom(t, h.Gateway.Store)
	}
	if got := attack(); got != "ZZ" {
		t.Fatalf("country of 127.0.0.1 %q, want none", got)
	}
	before := core.RunningModule[*geo.GeoService](t, h.Gateway)
	hosting := mustAddr("203.0.113.5")
	if got := core.RunningModule[*dashboard.DashboardService](t, h.Gateway).GeoOf(hosting); got.NetClass != "hosting" || core.NetClass(h.Gateway, hosting) != "hosting" {
		t.Fatalf("geo of %s: %+v", hosting, got)
	}

	// The other database knows the loopback address and nothing else.
	saved := geo.FixtureEntries
	geo.FixtureEntries = []geo.FixtureEntry{{CIDR: "127.0.0.0/8", Country: "FR", ASOrg: "Example (TEST ONLY)", NetClass: "mobile", ASN: 64499}}
	other := filepath.Join(h.Dir, "other", "geo.mmdb")
	err := geo.WriteFixture(other)
	geo.FixtureEntries = saved
	if err != nil {
		t.Fatal(err)
	}
	path, text := siteFile(t, h)
	next := strings.Replace(text, filepath.Join(h.Dir, "geo", "geo.mmdb"), other, 1)
	if next == text {
		t.Fatal("schild.yaml names no geo database")
	}
	if err := os.WriteFile(path, []byte(next), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Reload(); err != nil {
		t.Fatal(err)
	}
	if got := attack(); got != "FR" {
		t.Errorf("country after the reload %q, want FR", got)
	}
	local := mustAddr("127.0.0.1")
	if got := core.RunningModule[*dashboard.DashboardService](t, h.Gateway).GeoOf(local); got.Country != "FR" || got.ASN != 64499 || core.NetClass(h.Gateway, local) != "mobile" || core.NetClass(h.Gateway, hosting) != "unknown" {
		t.Errorf("the app asks the old database: %+v", got)
	}
	if got := apptest.Module[*agentapi.AgentAPIService](h).Blocks.NetClass(local); got != "mobile" {
		t.Errorf("net class of the agent API %q", got)
	}
	// Many people share a mobile address, so it may open more connections.
	perClient := h.Gateway.Config().WAF.Connections.MaxPerClient
	ln := h.Gateway.Conns.Listen(&connsFrom{ip: net.IPv4(127, 9, 9, 9), left: perClient + 1}, false)
	opened := h.Gateway.Conns.Open()
	for {
		c, err := ln.Accept()
		if err != nil {
			break
		}
		defer c.Close()
	}
	if got := h.Gateway.Conns.Open() - opened; got != perClient+1 {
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
	if ov := core.RunningModule[*dashboard.DashboardService](t, h.Gateway).Overview(t.Context()); ov.GeoDB == nil || ov.GeoDB.Source == "" {
		t.Fatalf("overview: %+v", ov.GeoDB)
	}
	if _, err := h.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, bundled := geo.FindDatabaseFile(other); bundled {
		t.Skip("a bundled geo database is installed on this machine")
	}
	if ov := core.RunningModule[*dashboard.DashboardService](t, h.Gateway).Overview(t.Context()); ov.GeoDB != nil {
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
	gw, err := core.NewGateway(t.Context(), core.Options{ConfigPath: filepath.Join(h.Dir, "schild.yaml"), Modules: apptest.NeededModules(t), NoListeners: true})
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
	gw.Gate.Handler(http.NotFoundHandler()).ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("attack: %d", w.Code)
	}
	gw.Events.Flush(t.Context())
	if got := blockedFrom(t, gw.Store); got != "ZZ" {
		t.Errorf("country %q, want ZZ", got)
	}
	if got := core.RunningModule[*dashboard.DashboardService](t, gw).GeoOf(mustAddr("203.0.113.5")); got.Country != "ZZ" || got.NetClass != "unknown" || core.NetClass(gw, mustAddr("203.0.113.5")) != "unknown" {
		t.Errorf("geo of an address: %+v", got)
	}
	ov := core.RunningModule[*dashboard.DashboardService](t, gw).Overview(t.Context())
	var codes []string
	for _, reason := range ov.Baseline.Reasons {
		codes = append(codes, reason.Code)
	}
	if ov.GeoDB != nil || !slices.Contains(codes, "geo_db_old") {
		t.Errorf("overview: %+v, reasons %v", ov.GeoDB, codes)
	}
}
