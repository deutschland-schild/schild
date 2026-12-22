//go:build !release

package app_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	integrationapi "github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/impl"
)

// TestIntegrationAPIReleasesAutomaticBlocksOnly: blocks:release ends the
// block of a scenario and no block a person or an agent set. The incidents
// are stored as the dashboard, the agent API and the gate store them: the
// decision sources name who set the block, the reason is text.
func TestIntegrationAPIReleasesAutomaticBlocksOnly(t *testing.T) {
	addr := apptest.FreeAddr(t)
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: twoWebsites, Extra: fmt.Sprintf("integration_api:\n  enabled: true\n  listen: %q\n", addr)})
	p := &portal{t: t, base: "http://" + addr + contract.Prefix, called: map[string]bool{}}
	key, _ := addPortalKey(t, h, "hoster-a", []string{"a.example"}, contract.CapBlocksRelease)
	sess := p.session(key, "a.example", "u-hoster-a", contract.CapBlocksRelease)

	ctx, now := context.Background(), time.Now().UTC()
	block := func(n int, incident, ip, source, token, reason string, sources ...string) {
		t.Helper()
		event := fmt.Sprintf("11111111-2222-4333-8444-%012d", n)
		if err := h.App.Store.InsertEvents(ctx, []*store.EventRow{{ID: event, Time: now, Type: "request.blocked", IP: ip, Host: "a.example", Path: "/",
			Status: 403, Outcome: "blocked", Incident: incident, Body: []byte("{}"), Site: "a.example"}}); err != nil {
			t.Fatal(err)
		}
		if err := h.App.Store.InsertIncident(ctx, &store.Incident{Incident: incident, EventID: event, Time: now, IP: ip, Status: "blocked", Reason: reason,
			Sources: sources, Site: "a.example"}); err != nil {
			t.Fatal(err)
		}
		if _, created := h.App.Behaviour.SetAgentBlock(behaviour.AgentBlock{IP: netip.MustParseAddr(ip), Source: source, TokenID: token, NetClass: "hosting",
			Duration: 15 * time.Minute, Incident: incident, EventID: event, Time: time.Now()}); !created {
			t.Fatalf("block of %s not set", ip)
		}
	}
	release := func(incident string) bool {
		t.Helper()
		var res integrationapi.ReleaseResult
		b := p.ok(integrationapi.OpReleaseBlock, 200, "POST", "/blocks/"+incident+"/release", sess, map[string]any{"reason": "customer asked"})
		if err := json.Unmarshal([]byte(b), &res); err != nil || res.Incident != incident {
			t.Fatalf("releaseBlock %s: %s", incident, b)
		}
		return res.Released
	}
	lifts := func() string {
		t.Helper()
		items, _, err := h.App.Audit.List(ctx, auditlog.Filter{Way: "integration"}, "", 50)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range items {
			if raw, _ := json.Marshal(e); strings.Contains(string(raw), `"block.lift"`) {
				out = append(out, string(raw))
			}
		}
		return strings.Join(out, "\n")
	}

	block(1, "K7QM-2D41", "203.0.113.41", behaviour.DashboardSource, "", "dashboard: scanner", behaviour.DashboardSource)
	block(2, "K7QM-2D42", "203.0.113.42", "", "tok1", "agent night-watch: scanner", behaviour.AgentSource+"tok1")
	block(3, "K7QM-2D43", "203.0.113.43", "scan", "", "scan", "behaviour:scan")

	for _, manual := range []string{"K7QM-2D41", "K7QM-2D42"} {
		if release(manual) {
			t.Errorf("%s: a block set by hand or by an agent was released", manual)
		}
		if !h.App.Behaviour.IncidentRunning(manual) {
			t.Errorf("%s: the block does not run any more", manual)
		}
	}
	if l := lifts(); l != "" {
		t.Errorf("audit entries of a release that was refused: %s", l)
	}

	if !release("K7QM-2D43") {
		t.Error("the automatic block was not released")
	}
	if h.App.Behaviour.IncidentRunning("K7QM-2D43") {
		t.Error("the automatic block still runs")
	}
	if l := lifts(); !strings.Contains(l, "K7QM-2D43") || !strings.Contains(l, "customer asked") || strings.Contains(l, "K7QM-2D41") || strings.Contains(l, "K7QM-2D42") {
		t.Errorf("audit entry of the release: %s", l)
	}
	h.WaitFor("the incident of the released block reads unblocked", func() bool {
		in, err := h.App.Store.GetIncident(ctx, "K7QM-2D43")
		return err == nil && in.Status == "unblocked" && in.AllowlistEntry == ""
	})
	// A second release finds no running block and changes nothing.
	if release("K7QM-2D43") {
		t.Error("a block that had ended was released again")
	}
}
