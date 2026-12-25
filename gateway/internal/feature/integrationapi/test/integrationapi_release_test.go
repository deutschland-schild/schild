//go:build !release

package test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/decisions"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/api_clients"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	behaviour_impl "github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
)

// TestIntegrationAPIReleasesAutomaticBlocksOnly: blocks:release ends the
// block of a scenario and no block a person or an agent set. The incidents
// are stored as the dashboard, the agent API and the gate store them: the
// decision sources name who set the block, the reason is text.
func TestIntegrationAPIReleasesAutomaticBlocksOnly(t *testing.T) {
	addr := apptest.FreeAddr(t)
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: apptest.TwoWebsites, ModuleSettings: api_clients.IntegrationAPIOn(addr)})
	p := &api_clients.Portal{T: t, Base: "http://" + addr + contract.Prefix, Called: map[string]bool{}}
	key, _ := api_clients.AddPortalKey(t, h, "hoster-a", []string{"a.example"}, contract.CapBlocksRelease)
	sess := p.Session(key, "a.example", "u-hoster-a", contract.CapBlocksRelease)

	ctx, now := context.Background(), time.Now().UTC()
	block := func(n int, incident decisions.Incident, ip string, by decisions.Source, reason string, sources ...decisions.Source) {
		t.Helper()
		event := fmt.Sprintf("11111111-2222-4333-8444-%012d", n)
		if err := stored_events.InsertEvents(ctx, apptest.DatabaseOf(h.Gateway), []*stored_events.EventRow{{ID: event, Time: now, Type: "request.blocked", IP: ip, Host: "a.example", Path: "/",
			Status: 403, Outcome: "blocked", Incident: incident, Body: []byte("{}"), Site: "a.example"}}); err != nil {
			t.Fatal(err)
		}
		if err := stored_events.InsertIncident(ctx, apptest.DatabaseOf(h.Gateway), &stored_events.Incident{Incident: incident, EventID: event, Time: now, IP: ip, Status: "blocked", Reason: reason,
			Sources: sources, Site: "a.example"}); err != nil {
			t.Fatal(err)
		}
		if _, created := apptest.BehaviourOf(h.Gateway).Engine.SetAgentBlock(behaviour.NewBlock{Client: netip.MustParseAddr(ip), By: by, NetClass: netclass.Hosting,
			Duration: 15 * time.Minute, EventID: event, Time: time.Now()}, incident); !created {
			t.Fatalf("block of %s not set", ip)
		}
	}
	release := func(incident decisions.Incident) bool {
		t.Helper()
		var res behaviour_impl.ReleaseResult
		b := p.Ok("releaseBlock", 200, "POST", "/blocks/"+incident.String()+"/release", sess, map[string]any{"reason": "customer asked"})
		if err := json.Unmarshal([]byte(b), &res); err != nil || res.Incident != incident {
			t.Fatalf("releaseBlock %s: %s", incident, b)
		}
		return res.Released
	}
	lifts := func() string {
		t.Helper()
		items, _, err := apptest.AuditLogOf(h.Gateway).List(ctx, audit_log.Filter{Way: author.Integration}, "", 50)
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

	block(1, decisions.IncidentOfRecord("K7QM-2D49"), "203.0.113.41", decisions.Dashboard, "dashboard: scanner", decisions.Dashboard)
	block(2, decisions.IncidentOfRecord("K7QM-2D42"), "203.0.113.42", decisions.Agent("tok1"), "agent night-watch: scanner", decisions.Agent("tok1"))
	block(3, decisions.IncidentOfRecord("K7QM-2D43"), "203.0.113.43", decisions.Behaviour("scan"), "scan", decisions.Behaviour("scan"))

	for _, manual := range []string{"K7QM-2D49", "K7QM-2D42"} {
		if release(decisions.IncidentOfRecord(manual)) {
			t.Errorf("%s: a block set by hand or by an agent was released", manual)
		}
		if !apptest.BehaviourOf(h.Gateway).Engine.IncidentRunning(decisions.IncidentOfRecord(manual)) {
			t.Errorf("%s: the block does not run any more", manual)
		}
	}
	if l := lifts(); l != "" {
		t.Errorf("audit entries of a release that was refused: %s", l)
	}

	if !release(decisions.IncidentOfRecord("K7QM-2D43")) {
		t.Error("the automatic block was not released")
	}
	if apptest.BehaviourOf(h.Gateway).Engine.IncidentRunning(decisions.IncidentOfRecord("K7QM-2D43")) {
		t.Error("the automatic block still runs")
	}
	if l := lifts(); !strings.Contains(l, "K7QM-2D43") || !strings.Contains(l, "customer asked") || strings.Contains(l, "K7QM-2D49") || strings.Contains(l, "K7QM-2D42") {
		t.Errorf("audit entry of the release: %s", l)
	}
	h.WaitFor("the incident of the released block reads unblocked", func() bool {
		in, err := stored_events.GetIncident(ctx, apptest.DatabaseOf(h.Gateway), decisions.IncidentOfRecord("K7QM-2D43"))
		return err == nil && in.Status == "unblocked" && in.AllowlistEntry == ""
	})
	// A second release finds no running block and changes nothing.
	if release(decisions.IncidentOfRecord("K7QM-2D43")) {
		t.Error("a block that had ended was released again")
	}
}
