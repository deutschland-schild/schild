package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/contract/rules"
)

type mockGateway struct {
	mu           sync.Mutex
	incidents    []agentapi.Incident
	received     []agentapi.BlockRequest
	lifted       []string
	refuseBlocks bool
	unchanged    bool
}

func (g *mockGateway) server() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/agent/v0/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"node_name": "gw-mock",
				"overview":  map[string]any{"version": "0.1.0-alpha.18", "profile": "production"},
				"settings":  map[string]any{"profile": "production"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/agent/v0/websites":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"websites": []map[string]any{
					{
						"id":         "shop.example",
						"label":      "shop.example",
						"protection": "block",
						"status":     "ok",
						"now": map[string]any{
							"requests_per_s":       12.5,
							"stopped_share":        0.04,
							"latency_total_p95_ms": 18.0,
						},
					},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/agent/v0/blocks":
			_ = json.NewEncoder(w).Encode(agentapi.BlockList{Items: []agentapi.ActiveBlock{}, Total: len(g.received)})
		case r.Method == http.MethodGet && r.URL.Path == "/agent/v0/incidents":
			from, err1 := time.Parse(time.RFC3339, r.URL.Query().Get("from"))
			to, err2 := time.Parse(time.RFC3339, r.URL.Query().Get("to"))
			if err1 != nil || err2 != nil || !from.Before(to) {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"code": "invalid", "detail": "from/to required RFC 3339"})
				return
			}
			_ = json.NewEncoder(w).Encode(agentapi.IncidentPage{Items: g.incidents})
		case r.Method == http.MethodPost && r.URL.Path == "/agent/v0/blocks":
			if g.refuseBlocks {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"code": "duration_over_cap", "detail": "too long"})
				return
			}
			var req agentapi.BlockRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			g.received = append(g.received, req)
			inc, err := decisions.ParseIncident("F2TM-4XWD")
			if err != nil {
				panic(err)
			}
			_ = json.NewEncoder(w).Encode(agentapi.BlockResult{Effect: rules.EffectBlock, Changed: !g.unchanged, Incident: inc, DurationS: req.DurationS})
		case r.Method == http.MethodPost && len(r.URL.Path) > len("/agent/v0/incidents/") && r.URL.Path[len(r.URL.Path)-5:] == "/lift":
			g.lifted = append(g.lifted, r.URL.Path)
			_ = json.NewEncoder(w).Encode(map[string]any{"lifted": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func mustIncident(t *testing.T, s string) decisions.Incident {
	t.Helper()
	inc, err := decisions.ParseIncident(s)
	if err != nil {
		t.Fatalf("parse incident %q: %v", s, err)
	}
	return inc
}

// K1: fresh store Overview must never serialize null slices.
func TestEmptyOverviewNonNilSlices(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	mgr := NewManager(st, nil, nil, nil)
	ov, err := mgr.Overview()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(ov)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), ":null") {
		t.Fatalf("overview JSON contains null slice: %s", raw)
	}
}

func TestAutoGroupPropagationAndGuardrails(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	mgr := NewManager(st, nil, nil, func() time.Time { return time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC) })

	grp, err := mgr.SaveGroup(Group{ID: "wp", Name: "WordPress-Kunden", BlockPropagation: BlockPropAuto, RuleRollout: RuleRolloutAutoDetect}, false)
	if err != nil {
		t.Fatal(err)
	}

	gw1Mock := &mockGateway{
		incidents: []agentapi.Incident{
			{
				Incident: mustIncident(t, "K7QM-4XWD"),
				Status:   "blocked",
				IP:       "198.51.100.42",
				Reason:   "xmlrpc bruteforce " + strings.Repeat("ä", 320), // H3: long UTF-8 reason
				Block:    &agentapi.IncidentBlock{Source: decisions.AnyBehaviour, NetClass: netclass.Hosting, DurationS: 200000},
			},
			{
				// Guardrail: cgnat must never be auto-propagated.
				Incident: mustIncident(t, "M8RN-5YXE"),
				Status:   "blocked",
				IP:       "198.51.100.99",
				Reason:   "cgnat user",
				Block:    &agentapi.IncidentBlock{Source: decisions.AnyBehaviour, NetClass: netclass.CGNAT, DurationS: 3600},
			},
			{
				// Guardrail: private IP must never be auto-propagated.
				Incident: mustIncident(t, "N9SP-6ZYF"),
				Status:   "blocked",
				IP:       "10.0.0.5",
				Reason:   "private",
				Block:    &agentapi.IncidentBlock{Source: decisions.AnyBehaviour, NetClass: netclass.Unknown, DurationS: 3600},
			},
		},
	}
	gw2Mock := &mockGateway{}
	srv1 := gw1Mock.server()
	defer srv1.Close()
	srv2 := gw2Mock.server()
	defer srv2.Close()

	gw1, err := mgr.SaveGateway(Gateway{ID: "gw-1", Name: "wp-nord-01", Endpoint: srv1.URL, Token: "sat1_secret_token_1", GroupID: grp.ID}, false)
	if err != nil {
		t.Fatal(err)
	}
	// M10: JSON marshal of Gateway must never include token.
	gwJSON, _ := json.Marshal(gw1)
	if strings.Contains(string(gwJSON), "sat1_secret_token_1") || !gw1.HasToken {
		t.Fatalf("token leaked or HasToken false: %s", gwJSON)
	}
	if _, err := mgr.SaveGateway(Gateway{ID: "gw-2", Name: "wp-sued-02", Endpoint: srv2.URL, Token: "sat1_secret_token_2", GroupID: grp.ID}, false); err != nil {
		t.Fatal(err)
	}

	// M9: cannot delete group while gateways are attached.
	if err := st.DeleteGroup(grp.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict deleting non-empty group, got %v", err)
	}

	mgr.SyncAll(context.Background())

	gw2Mock.mu.Lock()
	got := append([]agentapi.BlockRequest(nil), gw2Mock.received...)
	gw2Mock.mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("want 1 propagated block on gw2, got %d: %+v", len(got), got)
	}
	if got[0].Target.Address != "198.51.100.42" || got[0].DurationS != MaxAutoPropTTLSeconds || got[0].OriginGateway != "wp-nord-01" || got[0].GroupID != "wp" {
		t.Fatalf("unexpected propagated block: %+v", got[0])
	}
	// H3: loop-prevention prefix must survive long UTF-8 reasons.
	if !strings.HasPrefix(got[0].Reason, fleetReasonPrefix) {
		t.Fatalf("missing fleet prefix on reason: %q", got[0].Reason)
	}

	// Second sync must not duplicate propagation.
	mgr.SyncAll(context.Background())
	gw2Mock.mu.Lock()
	if len(gw2Mock.received) != 1 {
		t.Fatalf("duplicate propagation on second sync: %d", len(gw2Mock.received))
	}
	gw2Mock.mu.Unlock()

	// Lift block propagates lift to gw2.
	ov, err := mgr.Overview()
	if err != nil || len(ov.Blocks) != 1 {
		t.Fatalf("overview blocks: %v %+v", err, ov.Blocks)
	}
	if ov.Gateways[0].Version != "0.1.0-alpha.18" {
		t.Fatalf("want nested overview.version decoded, got %q", ov.Gateways[0].Version)
	}
	if len(ov.Websites) == 0 || ov.Websites[0].Mode != "block" || ov.Websites[0].RequestsPerSec != 12.5 || ov.Websites[0].BlockedPct != 4.0 {
		t.Fatalf("unexpected synced WebsiteSummary snapshot: %+v", ov.Websites)
	}
	if err := mgr.LiftBlock(context.Background(), ov.Blocks[0].ID, "false positive"); err != nil {
		t.Fatal(err)
	}
	gw2Mock.mu.Lock()
	if len(gw2Mock.lifted) != 1 {
		t.Fatalf("want 1 lift on gw2, got %d", len(gw2Mock.lifted))
	}
	gw2Mock.mu.Unlock()
}

// H1 & H2: all-refused rollout fails; changed:false incidents are never lifted.
func TestRolloutRefusalAndUnchangedBlock(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	mgr := NewManager(st, nil, nil, nil)

	refusing := &mockGateway{refuseBlocks: true}
	srvRef := refusing.server()
	defer srvRef.Close()
	if _, err := mgr.SaveGateway(Gateway{ID: "gw-ref", Name: "gw-ref", Endpoint: srvRef.URL, Token: "sat1_x", GroupID: "default"}, false); err != nil {
		t.Fatal(err)
	}

	// H1: rollout must return an error when every gateway refuses.
	if _, err := mgr.RolloutBlock(context.Background(), RolloutBlockRequest{IP: "198.51.100.55", DurationS: 604800, Reason: "test"}); err == nil {
		t.Fatal("expected error when all target gateways refused")
	}

	// H2: when gateway answers changed:false (already blocked locally), LiftBlock must not lift it.
	unchanged := &mockGateway{unchanged: true}
	srvUnch := unchanged.server()
	defer srvUnch.Close()
	if _, err := mgr.SaveGateway(Gateway{ID: "gw-u", Name: "gw-u", Endpoint: srvUnch.URL, Token: "sat1_u", GroupID: "default"}, false); err != nil {
		t.Fatal(err)
	}
	blk, err := mgr.RolloutBlock(context.Background(), RolloutBlockRequest{IP: "198.51.100.55", GatewayID: "gw-u", DurationS: 3600, Reason: "test"})
	if err != nil {
		t.Fatalf("rollout on unchanged gateway failed: %v", err)
	}
	if len(blk.Incidents) != 0 {
		t.Fatalf("H2: changed:false incident must not be stored for lifting: %+v", blk.Incidents)
	}
	if err := mgr.LiftBlock(context.Background(), blk.ID, "undo"); err != nil {
		t.Fatal(err)
	}
	unchanged.mu.Lock()
	if len(unchanged.lifted) != 0 {
		t.Fatalf("H2: pre-existing local block was lifted: %+v", unchanged.lifted)
	}
	unchanged.mu.Unlock()
}

// Guardrails: a zoned IPv6 literal and a shared net class (cgnat, mobile, tor)
// are never rolled out to the fleet, matching handleSourceIncident.
func TestRolloutGuardrails(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	mgr := NewManager(st, nil, nil, nil)

	gw := &mockGateway{}
	srv := gw.server()
	defer srv.Close()
	if _, err := mgr.SaveGateway(Gateway{ID: "gw-g", Name: "gw-g", Endpoint: srv.URL, Token: "sat1_g", GroupID: "default"}, false); err != nil {
		t.Fatal(err)
	}

	// A zoned literal names an interface of the sender's host, not a client.
	for _, zoned := range []string{"fe80::1%eth0", "fc00::1%x", "::1%lo"} {
		if _, err := mgr.RolloutBlock(context.Background(), RolloutBlockRequest{IP: zoned, GatewayID: "gw-g", DurationS: 3600, Reason: "zoned"}); err == nil {
			t.Errorf("zoned %s was rolled out", zoned)
		}
	}
	// cgnat, mobile and tor addresses are shared and stay unblocked (D29).
	for _, nc := range []string{"cgnat", "mobile", "tor", " CGNAT "} {
		if _, err := mgr.RolloutBlock(context.Background(), RolloutBlockRequest{IP: "198.51.100.55", NetClass: nc, GatewayID: "gw-g", DurationS: 3600, Reason: "shared"}); err == nil {
			t.Errorf("net class %q was rolled out", nc)
		}
	}
	gw.mu.Lock()
	if len(gw.received) != 0 {
		t.Fatalf("refused rollouts reached a gateway: %+v", gw.received)
	}
	gw.mu.Unlock()

	// A normal address and class still roll out.
	if _, err := mgr.RolloutBlock(context.Background(), RolloutBlockRequest{IP: "198.51.100.55", NetClass: "hosting", GatewayID: "gw-g", DurationS: 3600, Reason: "ok"}); err != nil {
		t.Fatalf("valid rollout failed: %v", err)
	}
	gw.mu.Lock()
	if len(gw.received) != 1 || gw.received[0].Target.Address != "198.51.100.55" {
		t.Fatalf("unexpected rollout: %+v", gw.received)
	}
	gw.mu.Unlock()
}

// H5 & H6: endpoint validation + deleted gateway is not resurrected by UpdateGatewaySync.
func TestEndpointValidationAndNoResurrection(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	mgr := NewManager(st, nil, nil, nil)

	for _, bad := range []string{
		"http://10.0.0.5:8789",       // non-loopback plain http
		"https://gw.example/extra",   // path not allowed
		"https://user:pw@gw.example", // userinfo not allowed
		"https://gw.example?foo=bar", // query not allowed
		"ftp://127.0.0.1:8789",       // wrong scheme
	} {
		if _, err := mgr.SaveGateway(Gateway{Name: "bad", Endpoint: bad, GroupID: "default"}, false); err == nil {
			t.Fatalf("expected endpoint %q to be rejected", bad)
		}
	}

	// H5: UpdateGatewaySync on deleted gateway returns ErrNotFound and does not resurrect it.
	if err := st.UpdateGatewaySync("deleted-id", "ok", "0.1", "", nil, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestFleetRuleValidation(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	mgr := NewManager(st, nil, nil, nil)

	if _, err := mgr.CreateRule("bad", "all", "block", `SecRule REMOTE_ADDR "@ipMatch 1.2.3.4" "id:7700101,phase:1,deny,status:403,msg:'bad'"`); err == nil {
		t.Fatal("expected seclang rejection for REMOTE_ADDR")
	}

	valid := `SecRule REQUEST_URI "@streq /xmlrpc.php" "id:7700142,phase:2,deny,status:403,log,severity:'CRITICAL',rev:'1',msg:'XML-RPC multicall',t:none,chain"` + "\n" +
		`SecRule REQUEST_BODY "@contains system.multicall" "t:none"`
	r, err := mgr.CreateRule("XML-RPC Multicall", "all", "block", valid)
	if err != nil {
		t.Fatalf("valid fleet rule rejected: %v", err)
	}
	if r.ID != "7700142" || r.Version != 1 {
		t.Fatalf("unexpected rule: %+v", r)
	}
	// M3: duplicate rule ID must return ErrConflict, not silently overwrite.
	if _, err := mgr.CreateRule("Duplicate", "all", "block", valid); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate rule ID, got %v", err)
	}
}

func TestFleetEventRingAndSSEStream(t *testing.T) {
	// Ring buffer deduplication, eviction, and filtering.
	ring := NewEventRing(2)
	ring.Add(FleetEvent{ID: "e1", GatewayID: "gw1", GroupID: "g1", Site: "shop.example", Outcome: "passed", Score: 2, Source: "sse"})
	ring.Add(FleetEvent{ID: "e1", GatewayID: "gw1", GroupID: "g1", Site: "shop.example", Outcome: "passed", Score: 2, Source: "sse"}) // dup
	ring.Add(FleetEvent{ID: "e2", GatewayID: "gw1", GroupID: "g1", Site: "shop.example", Outcome: "blocked", Score: 8, Source: "sse"})
	ring.Add(FleetEvent{ID: "e3", GatewayID: "gw2", GroupID: "g2", Site: "blog.example", Outcome: "would_block", Score: 6, Source: "poll"})
	if ring.Count() != 2 {
		t.Fatalf("expected ring cap 2, got %d", ring.Count())
	}
	got := ring.Query(EventFilter{Outcome: "blocked", MinScore: 5})
	if len(got) != 1 || got[0].ID != "e2" {
		t.Fatalf("unexpected filtered query: %+v", got)
	}

	// Live SSE stream ingestion from a mock gateway speaking alpha.18+ OpenAPI shapes.
	sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/agent/v0/events/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("retry: 3000\n\nid: ev-live-1\nevent: event\ndata: {\"id\":\"ev-live-1\",\"site\":\"shop.example\",\"type\":\"schild.request.blocked.v1\",\"outcome\":\"blocked\",\"score\":10,\"rules\":[\"941100\"],\"summary\":\"XSS attempt\",\"geo\":{\"net_class\":\"hosting\"}}\n\n"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-r.Context().Done()
		case "/agent/v0/status":
			_ = json.NewEncoder(w).Encode(map[string]any{"node_name": "sse-gw", "overview": map[string]any{"version": "0.1.0-alpha.18"}})
		case "/agent/v0/websites":
			_ = json.NewEncoder(w).Encode(map[string]any{"websites": []map[string]any{{"id": "shop.example", "label": "shop.example", "protection": "block", "status": "ok"}}})
		case "/agent/v0/monitoring/now":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"generated_at": "2026-12-31T10:00:00Z",
				"traffic": map[string]any{
					"requests_per_s":       42.5,
					"stopped_share":        0.032,
					"latency_total_p95_ms": 18.4,
				},
				"sites": []map[string]any{
					{"site": "shop.example", "label": "shop.example", "requests_per_s": 42.5, "stopped_share": 0.032},
				},
			})
		case "/agent/v0/blocks":
			_ = json.NewEncoder(w).Encode(agentapi.BlockList{Items: []agentapi.ActiveBlock{}, Total: 2})
		default:
			http.NotFound(w, r)
		}
	}))
	defer sseSrv.Close()

	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	mgr := NewManager(st, nil, nil, nil)
	gw, err := mgr.SaveGateway(Gateway{Name: "sse-gw", Endpoint: sseSrv.URL, Token: "tok", GroupID: "default"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.SyncGateway(context.Background(), gw.ID); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go mgr.RunStreams(ctx)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(mgr.Events.Query(EventFilter{GatewayID: gw.ID})) > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	evs := mgr.Events.Query(EventFilter{GatewayID: gw.ID})
	if len(evs) != 1 || evs[0].ID != "ev-live-1" || evs[0].Source != "sse" || evs[0].NetClass != "hosting" || evs[0].RuleID != "941100" {
		t.Fatalf("expected live SSE event with rule from rules[], got %+v", evs)
	}
	ov, err := mgr.Overview()
	if err != nil {
		t.Fatal(err)
	}
	if ov.LiveStreams != 1 || ov.EventCount != 1 {
		t.Fatalf("expected 1 live stream and 1 event in overview, got streams=%d events=%d", ov.LiveStreams, ov.EventCount)
	}
	if len(ov.Gateways) != 1 || ov.Gateways[0].Metrics == nil || ov.Gateways[0].Metrics.RequestsPerSec != 42.5 || ov.Gateways[0].Metrics.ActiveBlocks != 2 || ov.Gateways[0].Metrics.LatencyP95MS != 18.4 {
		t.Fatalf("expected live gateway metrics from alpha.18 MonitoringNow + BlockList, got %+v", ov.Gateways[0].Metrics)
	}
	if len(ov.Websites) != 1 || ov.Websites[0].RequestsPerSec != 42.5 {
		t.Fatalf("expected site metrics updated from MonitoringNow.sites[], got %+v", ov.Websites)
	}
}
