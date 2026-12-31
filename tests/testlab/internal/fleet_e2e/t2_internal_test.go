package fleet_e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/keys"
)

// RFC 5737 TEST-NET addresses only (never real visitor IPs).
const (
	ipManualBlock    = "198.51.100.42"
	ipAutoPropagate  = "203.0.113.55"
	ipAllowlistedOnB = "198.51.100.200"
	ipCleanVisitor   = "192.0.2.77"
)

var tokenPattern = regexp.MustCompile(`sat1_[A-Za-z0-9_-]+`)

// TestT2InternalFleetEndToEnd exercises the RFC-0146 §6 `t2-internal` topology
// end-to-end with two real headless `schild` gateways and one real internal
// `schild-lab` binary:
//   - gateway registration, status/websites/monitoring polling, auto group
//   - strict fleet:blocks vs blocks:write scope enforcement (AC-1)
//   - live SSE event ingestion + automatic cross-gateway block propagation
//   - loop prevention (origin_gateway/group_id does not bounce back)
//   - local allowlist precedence on Gateway B
//   - manual group block rollout & one-click group lift
//   - two-zone privacy isolation (zero visitor IPs in store.db, queue/, or IP-free APIs)
//   - outage isolation (stopping schild-lab has zero impact on Gateway A/B HTTP traffic)
func TestT2InternalFleetEndToEnd(t *testing.T) {
	root := repoRoot(t)

	// Keep the working directory short so caddy-admin.sock stays within
	// macOS's 104-byte Unix domain socket path limit.
	tmpBase := "/tmp"
	if st, err := os.Stat(tmpBase); err != nil || !st.IsDir() {
		tmpBase = os.TempDir()
	}
	runDir, err := os.MkdirTemp(tmpBase, "schild-t2i-")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}

	var procs []*managedProc
	stopAll := func() {
		for i := len(procs) - 1; i >= 0; i-- {
			procs[i].stop()
		}
	}
	t.Cleanup(func() {
		stopAll()
		if t.Failed() {
			for _, p := range procs {
				if raw, err := os.ReadFile(p.logPath); err == nil {
					t.Logf("=== %s log (last 4000 bytes) ===\n%s", p.name, tailString(string(raw), 4000))
				}
			}
		}
		_ = os.RemoveAll(runDir)
	})

	binDir := filepath.Join(runDir, "bin")
	labDir := filepath.Join(runDir, "lab")
	labKeysDir := filepath.Join(labDir, "keys")
	labDataDir := filepath.Join(labDir, "data")
	gwADir := filepath.Join(runDir, "gw-alpha")
	gwBDir := filepath.Join(runDir, "gw-beta")
	for _, d := range []string{binDir, labKeysDir, labDataDir, filepath.Join(gwADir, "data"), filepath.Join(gwBDir, "data")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	// Build real schild and schild-lab binaries with CGO_ENABLED=0.
	schildBin := filepath.Join(binDir, "schild")
	labBin := filepath.Join(binDir, "schild-lab")
	buildBinary(t, filepath.Join(root, "gateway"), "./cmd/schild", schildBin)
	buildBinary(t, filepath.Join(root, "lab"), "./cmd/schild-lab", labBin)

	// Local dummy upstream app behind both gateways.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprintf(w, "ok from t2-internal upstream (%s)\n", r.URL.Path)
	}))
	defer upstream.Close()
	upstreamHost := strings.TrimPrefix(upstream.URL, "http://")

	// Reserve 12 conflict-free loopback ports up front.
	ports := reserveLoopbackPorts(t, 12)
	gwAProxy, gwADash, gwAMetrics, gwAAgent := ports[0], ports[1], ports[2], ports[3]
	gwBProxy, gwBDash, gwBMetrics, gwBAgent := ports[4], ports[5], ports[6], ports[7]
	labIngest, labFeed, labDash, labMetrics := ports[8], ports[9], ports[10], ports[11]

	gwACfg := filepath.Join(gwADir, "Caddyfile")
	gwBCfg := filepath.Join(gwBDir, "Caddyfile")
	writeGatewayCaddyfile(t, gwACfg, "gw-alpha", filepath.Join(gwADir, "data"), gwAProxy, gwADash, gwAMetrics, gwAAgent, upstreamHost)
	writeGatewayCaddyfile(t, gwBCfg, "gw-beta", filepath.Join(gwBDir, "data"), gwBProxy, gwBDash, gwBMetrics, gwBAgent, upstreamHost)

	// Generate fresh ephemeral Ed25519 keys for schild-lab (no testkeys needed).
	_, labPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate lab key: %v", err)
	}
	sitePub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate site key: %v", err)
	}
	labKeyPath := filepath.Join(labKeysDir, "lab.key")
	if err := os.WriteFile(labKeyPath, keys.FormatSeedFile(labPriv), 0o600); err != nil {
		t.Fatalf("write lab key: %v", err)
	}
	labCfgPath := filepath.Join(labDir, "lab.yaml")
	labYAML := fmt.Sprintf(`config_version: 0
profile: test
identity: { operator: op-t2-internal, lab: lab-t2-internal }
listen:
  ingest: "127.0.0.1:%d"
  feed: "127.0.0.1:%d"
  dashboard: "127.0.0.1:%d"
  metrics: "127.0.0.1:%d"
channel: schild-main
keys:
  - { keyid: t2-lab-k1, private_key_file: %q, purposes: [ack, rules, checkpoint] }
issuers:
  - { id: issuer-t2-1 }
clients:
  - { keyid: t2-site-k1, public_key: %q, issuer: issuer-t2-1 }
publish: { checkpoint_interval_s: 30, checkpoint_ttl_s: 120 }
storage: { path: %q }
`, labIngest, labFeed, labDash, labMetrics, labKeyPath, keys.FormatPublicKey(sitePub), labDataDir)
	if err := os.WriteFile(labCfgPath, []byte(labYAML), 0o600); err != nil {
		t.Fatalf("write lab.yaml: %v", err)
	}

	const adminPass = "t2-internal-pass-123"
	runCmd(t, "", []string{"SCHILD_LAB_CONFIG=" + labCfgPath}, adminPass+"\n", labBin, "user", "add", "-name", "admin")

	// Pre-configure local allowlist on gw-beta and issue gateway tokens before boot.
	runCmd(t, "", nil, "", schildBin, "allow", ipAllowlistedOnB, "-ttl", "24h", "-label", "gw-beta-local-allow", "-config", gwBCfg)
	tokAlpha := issueGatewayToken(t, schildBin, gwACfg, "fleet:blocks", "t2-lab")
	tokBeta := issueGatewayToken(t, schildBin, gwBCfg, "fleet:blocks", "t2-lab")
	tokDirectAlpha := issueGatewayToken(t, schildBin, gwACfg, "fleet:blocks", "local-ops")
	tokBlocksWriteAlpha := issueGatewayToken(t, schildBin, gwACfg, "blocks:write", "non-fleet-agent")

	// Start gw-alpha, gw-beta, and schild-lab.
	gwAProc := startProc(t, "gw-alpha", filepath.Join(runDir, "gw-alpha.log"), nil, schildBin, "run", "--config", gwACfg)
	gwBProc := startProc(t, "gw-beta", filepath.Join(runDir, "gw-beta.log"), nil, schildBin, "run", "--config", gwBCfg)
	labProc := startProc(t, "schild-lab", filepath.Join(runDir, "lab.log"), []string{"SCHILD_LAB_CONFIG=" + labCfgPath}, labBin, "run")
	procs = append(procs, gwAProc, gwBProc, labProc)

	waitReady(t, fmt.Sprintf("http://127.0.0.1:%d/healthz", labMetrics), "schild-lab", 20*time.Second)
	waitReady(t, fmt.Sprintf("http://127.0.0.1:%d/readyz", gwAMetrics), "gw-alpha", 20*time.Second)
	waitReady(t, fmt.Sprintf("http://127.0.0.1:%d/readyz", gwBMetrics), "gw-beta", 20*time.Second)

	labClient := newLabAPIClient(t, fmt.Sprintf("http://127.0.0.1:%d", labDash), "admin", adminPass)
	gwAProxyURL := fmt.Sprintf("http://127.0.0.1:%d", gwAProxy)
	gwBProxyURL := fmt.Sprintf("http://127.0.0.1:%d", gwBProxy)
	gwAAgentURL := fmt.Sprintf("http://127.0.0.1:%d", gwAAgent)
	gwBAgentURL := fmt.Sprintf("http://127.0.0.1:%d", gwBAgent)

	// ── Phase 1: Registration, polling, auto group, AC-1 scope enforcement, live SSE ──
	var grp struct {
		ID               string `json:"id"`
		BlockPropagation string `json:"block_propagation"`
	}
	labClient.doJSON(t, http.MethodPost, "/api/v0/fleet/groups", map[string]any{
		"name":              "t2-auto",
		"description":       "RFC-0146 t2-internal automated group",
		"block_propagation": "auto",
		"rule_rollout":      "auto_detect",
	}, http.StatusOK, &grp)
	if grp.ID == "" || grp.BlockPropagation != "auto" {
		t.Fatalf("unexpected created group: %+v", grp)
	}

	var gwA, gwB struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		HasToken bool   `json:"has_token"`
	}
	labClient.doJSON(t, http.MethodPost, "/api/v0/fleet/gateways", map[string]any{
		"name":     "gw-alpha",
		"endpoint": gwAAgentURL,
		"token":    tokAlpha,
		"group_id": grp.ID,
	}, http.StatusOK, &gwA)
	labClient.doJSON(t, http.MethodPost, "/api/v0/fleet/gateways", map[string]any{
		"name":     "gw-beta",
		"endpoint": gwBAgentURL,
		"token":    tokBeta,
		"group_id": grp.ID,
	}, http.StatusOK, &gwB)
	if gwA.ID == "" || gwB.ID == "" || !gwA.HasToken || !gwB.HasToken {
		t.Fatalf("unexpected registered gateways: A=%+v B=%+v", gwA, gwB)
	}

	// Trigger initial sync on both gateways.
	labClient.doJSON(t, http.MethodPost, "/api/v0/fleet/gateways/"+gwA.ID+"/sync", nil, http.StatusOK, nil)
	labClient.doJSON(t, http.MethodPost, "/api/v0/fleet/gateways/"+gwB.ID+"/sync", nil, http.StatusOK, nil)

	// AC-1: blocks:write token must be rejected (403) when targeting a raw IP address.
	code, body := agentPostJSON(t, gwAAgentURL+"/agent/v0/blocks", tokBlocksWriteAlpha, map[string]any{
		"target":     map[string]any{"address": ipManualBlock},
		"duration_s": 600,
		"reason":     "blocks:write must not block raw IP",
	})
	if code != http.StatusForbidden || !strings.Contains(body, "scope_required") {
		t.Fatalf("AC-1: want 403 scope_required for blocks:write target.address, got %d %s", code, body)
	}

	// Verify baseline HTTP proxy traffic & generate a scored WAF event for SSE ingestion.
	assertProxyStatus(t, gwAProxyURL+"/hello", ipCleanVisitor, http.StatusOK)
	assertProxyStatus(t, gwBProxyURL+"/hello", ipCleanVisitor, http.StatusOK)
	_, _ = proxyRequest(t, gwAProxyURL+"/?q=%3Cscript%3Ealert(1)%3C/script%3E", ipCleanVisitor)

	// Wait for both live SSE streams and at least one ingested SSE event.
	waitUntil(t, 10*time.Second, "live SSE streams and overview metrics", func() (bool, string) {
		var ov overviewResp
		labClient.doJSON(t, http.MethodGet, "/api/v0/fleet/overview", nil, http.StatusOK, &ov)
		if ov.GatewaysTotal != 2 || ov.LiveStreams != 2 {
			return false, fmt.Sprintf("gateways=%d live_streams=%d", ov.GatewaysTotal, ov.LiveStreams)
		}
		for _, g := range ov.Gateways {
			if g.Version == "" || g.LastSyncAt == "" || len(g.Websites) == 0 || g.Metrics == nil || g.Metrics.StreamMode != "sse" {
				return false, fmt.Sprintf("gateway %s not fully synced: %+v", g.Name, g)
			}
		}
		var evs struct {
			Items []struct {
				Source string `json:"source"`
			} `json:"items"`
			LiveStreams int `json:"live_streams"`
		}
		labClient.doJSON(t, http.MethodGet, "/api/v0/fleet/events", nil, http.StatusOK, &evs)
		for _, e := range evs.Items {
			if e.Source == "sse" {
				return true, ""
			}
		}
		return false, fmt.Sprintf("waiting for sse event, got %d items", len(evs.Items))
	})

	// ── Phase 2: Live SSE auto-propagation (gw-alpha -> Lab -> gw-beta) & loop prevention ──
	assertProxyStatus(t, gwAProxyURL+"/hello", ipAutoPropagate, http.StatusOK)
	assertProxyStatus(t, gwBProxyURL+"/hello", ipAutoPropagate, http.StatusOK)

	// Block ipAutoPropagate directly on gw-alpha (without [fleet: prefix).
	code, body = agentPostJSON(t, gwAAgentURL+"/agent/v0/blocks", tokDirectAlpha, map[string]any{
		"target":     map[string]any{"address": ipAutoPropagate},
		"duration_s": 600,
		"reason":     "local scanner on alpha",
	})
	if code != http.StatusOK {
		t.Fatalf("direct local block on gw-alpha failed: %d %s", code, body)
	}
	assertProxyStatus(t, gwAProxyURL+"/hello", ipAutoPropagate, http.StatusForbidden)

	// Wait for SSE + auto-propagation to block ipAutoPropagate on gw-beta (no manual sync).
	waitUntil(t, 12*time.Second, "auto-propagation from gw-alpha to gw-beta", func() (bool, string) {
		st, _ := proxyRequest(t, gwBProxyURL+"/hello", ipAutoPropagate)
		return st == http.StatusForbidden, fmt.Sprintf("gw-beta status=%d", st)
	})

	var blocksResp struct {
		Items []fleetBlockView `json:"items"`
	}
	labClient.doJSON(t, http.MethodGet, "/api/v0/fleet/blocks", nil, http.StatusOK, &blocksResp)
	autoBlk := findBlockByIP(blocksResp.Items, ipAutoPropagate)
	if autoBlk == nil {
		t.Fatalf("expected auto-propagated fleet block for %s, got %+v", ipAutoPropagate, blocksResp.Items)
	}
	if autoBlk.OriginKind != "group_auto" || autoBlk.OriginGateway != "gw-alpha" || autoBlk.GroupID != grp.ID {
		t.Fatalf("unexpected auto-propagated block metadata: %+v", autoBlk)
	}
	if len(autoBlk.Results) != 1 || autoBlk.Results[0].Gateway != "gw-beta" || autoBlk.Results[0].Status != "blocked" {
		t.Fatalf("expected single target gw-beta=blocked, got %+v", autoBlk.Results)
	}

	// Loop prevention: repeated syncs of BOTH gw-beta and gw-alpha must never bounce back or duplicate.
	for range 2 {
		labClient.doJSON(t, http.MethodPost, "/api/v0/fleet/gateways/"+gwB.ID+"/sync", nil, http.StatusOK, nil)
		labClient.doJSON(t, http.MethodPost, "/api/v0/fleet/gateways/"+gwA.ID+"/sync", nil, http.StatusOK, nil)
	}
	labClient.doJSON(t, http.MethodGet, "/api/v0/fleet/blocks", nil, http.StatusOK, &blocksResp)
	if n := countBlocksByIP(blocksResp.Items, ipAutoPropagate); n != 1 {
		t.Fatalf("loop prevention failed: expected exactly 1 block for %s after syncs, got %d: %+v", ipAutoPropagate, n, blocksResp.Items)
	}
	// Verify gw-beta's incident carries the [fleet: loop-prevention marker.
	now := time.Now().UTC()
	incQ := url.Values{
		"from":   {now.Add(-1 * time.Hour).Format(time.RFC3339)},
		"to":     {now.Add(time.Minute).Format(time.RFC3339)},
		"status": {"blocked"},
		"limit":  {"50"},
	}
	incStatus, incBody := agentGet(t, gwBAgentURL+"/agent/v0/incidents?"+incQ.Encode(), tokBeta)
	if incStatus != http.StatusOK || !strings.Contains(incBody, "[fleet:group_auto") {
		t.Fatalf("expected gw-beta incident to carry [fleet:group_auto marker: status=%d body=%s", incStatus, incBody)
	}

	// ── Phase 3: Local allowlist precedence on Gateway B ──
	assertProxyStatus(t, gwAProxyURL+"/hello", ipAllowlistedOnB, http.StatusOK)
	assertProxyStatus(t, gwBProxyURL+"/hello", ipAllowlistedOnB, http.StatusOK)

	// Block ipAllowlistedOnB on gw-alpha, then trigger sync + manual group rollout.
	code, body = agentPostJSON(t, gwAAgentURL+"/agent/v0/blocks", tokDirectAlpha, map[string]any{
		"target":     map[string]any{"address": ipAllowlistedOnB},
		"duration_s": 600,
		"reason":     "allowlist precedence test",
	})
	if code != http.StatusOK {
		t.Fatalf("direct block for allowlist test on gw-alpha failed: %d %s", code, body)
	}
	assertProxyStatus(t, gwAProxyURL+"/hello", ipAllowlistedOnB, http.StatusForbidden)
	labClient.doJSON(t, http.MethodPost, "/api/v0/fleet/gateways/"+gwA.ID+"/sync", nil, http.StatusOK, nil)

	// Manual group rollout across gw-alpha + gw-beta must report gw-beta refused (own_address).
	var allowRollout fleetBlockView
	labClient.doJSON(t, http.MethodPost, "/api/v0/fleet/blocks", map[string]any{
		"ip":         ipAllowlistedOnB,
		"group_id":   grp.ID,
		"duration_s": 600,
		"reason":     "manual group rollout vs gw-beta allowlist",
	}, http.StatusOK, &allowRollout)
	var betaRefused bool
	for _, r := range allowRollout.Results {
		if r.Gateway == "gw-beta" && r.Status == "refused" && strings.Contains(r.Error, "own_address") {
			betaRefused = true
		}
	}
	if !betaRefused {
		t.Fatalf("expected gw-beta to refuse allowlisted IP with own_address, got results: %+v", allowRollout.Results)
	}
	// Data-plane verification: gw-beta still serves 200 OK to its allowlisted IP.
	assertProxyStatus(t, gwBProxyURL+"/hello", ipAllowlistedOnB, http.StatusOK)

	// ── Phase 4: Manual group block rollout + one-click group lift ──
	assertProxyStatus(t, gwAProxyURL+"/hello", ipManualBlock, http.StatusOK)
	assertProxyStatus(t, gwBProxyURL+"/hello", ipManualBlock, http.StatusOK)

	var manualBlk fleetBlockView
	labClient.doJSON(t, http.MethodPost, "/api/v0/fleet/blocks", map[string]any{
		"ip":         ipManualBlock,
		"group_id":   grp.ID,
		"duration_s": 600,
		"reason":     "manual fleet block for one-click lift",
	}, http.StatusOK, &manualBlk)
	if manualBlk.ID == "" || len(manualBlk.Incidents) != 2 {
		t.Fatalf("expected manual block placed on both gateways, got %+v", manualBlk)
	}
	assertProxyStatus(t, gwAProxyURL+"/hello", ipManualBlock, http.StatusForbidden)
	assertProxyStatus(t, gwBProxyURL+"/hello", ipManualBlock, http.StatusForbidden)

	// One-click group lift unblocks both gateways immediately.
	labClient.doJSON(t, http.MethodPost, "/api/v0/fleet/blocks/"+manualBlk.ID+"/lift", map[string]any{
		"reason": "one-click lift verification",
	}, http.StatusNoContent, nil)
	assertProxyStatus(t, gwAProxyURL+"/hello", ipManualBlock, http.StatusOK)
	assertProxyStatus(t, gwBProxyURL+"/hello", ipManualBlock, http.StatusOK)

	// Lifting the auto-propagated block unblocks gw-beta cleanly too.
	labClient.doJSON(t, http.MethodPost, "/api/v0/fleet/blocks/"+autoBlk.ID+"/lift", map[string]any{
		"reason": "lift auto-propagated block",
	}, http.StatusNoContent, nil)
	assertProxyStatus(t, gwBProxyURL+"/hello", ipAutoPropagate, http.StatusOK)

	// ── Phase 5: Two-zone privacy isolation (IP-free Lab APIs) ──
	testIPs := []string{ipManualBlock, ipAutoPropagate, ipAllowlistedOnB, ipCleanVisitor}
	ipFreeLabPaths := []string{
		"/api/v0/health",
		"/api/v0/patterns",
		"/api/v0/signals",
		"/api/v0/proposals",
		"/api/v0/bundles",
		"/api/v0/log",
		"/api/v0/settings",
	}
	for _, p := range ipFreeLabPaths {
		raw := labClient.getRaw(t, p)
		assertNoIPs(t, "lab API "+p, raw, testIPs)
	}
	for _, mp := range []string{"/metrics", "/export/d2"} {
		resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d%s", labMetrics, mp))
		if err != nil {
			t.Fatalf("GET lab metrics %s: %v", mp, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET lab metrics %s: status %d", mp, resp.StatusCode)
		}
		assertNoIPs(t, "lab metrics "+mp, b, testIPs)
	}

	// ── Phase 6: Outage isolation & on-disk store.db privacy check ──
	labProc.stop()

	// Confirm schild-lab is completely down.
	if resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/healthz", labMetrics)); err == nil {
		resp.Body.Close()
		t.Fatalf("expected schild-lab to be stopped, but /healthz returned %d", resp.StatusCode)
	}

	// On-disk two-zone storage check: store.db and queue/ must hold zero visitor IPs,
	// while fleet.db exists as a separate file.
	if _, err := os.Stat(filepath.Join(labDataDir, "fleet.db")); err != nil {
		t.Fatalf("expected fleet.db to exist separately: %v", err)
	}
	storeBytes, err := os.ReadFile(filepath.Join(labDataDir, "store.db"))
	if err != nil {
		t.Fatalf("read store.db: %v", err)
	}
	assertNoIPs(t, "store.db", storeBytes, testIPs)

	queueDir := filepath.Join(labDataDir, "queue")
	_ = filepath.WalkDir(queueDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			t.Errorf("read queue file %s: %v", path, rerr)
			return nil
		}
		assertNoIPs(t, "queue file "+filepath.Base(path), b, testIPs)
		return nil
	})

	// Both gateways continue serving HTTP requests unaffected while schild-lab is down,
	// and existing local blocks remain enforced.
	for i := range 20 {
		stA, bodyA := proxyRequest(t, fmt.Sprintf("%s/outage/%d", gwAProxyURL, i), ipCleanVisitor)
		if stA != http.StatusOK || !strings.Contains(bodyA, "ok from t2-internal upstream") {
			t.Fatalf("outage isolation failed on gw-alpha req %d: status=%d body=%q", i, stA, bodyA)
		}
		stB, bodyB := proxyRequest(t, fmt.Sprintf("%s/outage/%d", gwBProxyURL, i), ipCleanVisitor)
		if stB != http.StatusOK || !strings.Contains(bodyB, "ok from t2-internal upstream") {
			t.Fatalf("outage isolation failed on gw-beta req %d: status=%d body=%q", i, stB, bodyB)
		}
	}
	assertProxyStatus(t, gwAProxyURL+"/hello", ipAllowlistedOnB, http.StatusForbidden)
	assertProxyStatus(t, gwBProxyURL+"/hello", ipAllowlistedOnB, http.StatusOK)
}

// ── Test helpers ──

type overviewResp struct {
	Gateways []struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		Status     string `json:"status"`
		Version    string `json:"version"`
		LastSyncAt string `json:"last_sync_at"`
		Metrics    *struct {
			StreamMode   string `json:"stream_mode"`
			ActiveBlocks int    `json:"active_blocks"`
		} `json:"metrics"`
		Websites []struct {
			ID string `json:"id"`
		} `json:"websites"`
	} `json:"gateways"`
	GatewaysTotal int `json:"gateways_total"`
	LiveStreams   int `json:"live_streams"`
}

type fleetBlockView struct {
	ID            string            `json:"id"`
	IP            string            `json:"ip"`
	GroupID       string            `json:"group_id"`
	OriginGateway string            `json:"origin_gateway"`
	OriginKind    string            `json:"origin_kind"`
	Incidents     map[string]string `json:"incidents"`
	Results       []struct {
		Gateway string `json:"gateway"`
		Status  string `json:"status"`
		Error   string `json:"error"`
	} `json:"results"`
}

func findBlockByIP(items []fleetBlockView, ip string) *fleetBlockView {
	for i := range items {
		if items[i].IP == ip {
			return &items[i]
		}
	}
	return nil
}

func countBlocksByIP(items []fleetBlockView, ip string) int {
	n := 0
	for _, it := range items {
		if it.IP == ip {
			n++
		}
	}
	return n
}

func assertNoIPs(t *testing.T, where string, data []byte, ips []string) {
	t.Helper()
	for _, ip := range ips {
		if bytes.Contains(data, []byte(ip)) {
			t.Fatalf("privacy leak: visitor IP %s found in %s", ip, where)
		}
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.work")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not locate repo root (go.work) from cwd")
		}
		dir = parent
	}
}

func buildBinary(t *testing.T, dir, pkg, out string) {
	t.Helper()
	cmd := exec.Command("go", "build", "-o", out, pkg)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s in %s: %v\n%s", pkg, dir, err, b)
	}
}

func runCmd(t *testing.T, dir string, extraEnv []string, stdin string, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), extraEnv...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v failed: %v\n%s", name, args, err, b)
	}
	return string(b)
}

func issueGatewayToken(t *testing.T, schildBin, cfgPath, scope, label string) string {
	t.Helper()
	out := runCmd(t, "", nil, "", schildBin, "token", "add", "--config", cfgPath, "--scope", scope, "--expires", "7d", "--label", label)
	tok := tokenPattern.FindString(out)
	if tok == "" {
		t.Fatalf("failed to extract token from output:\n%s", out)
	}
	return tok
}

func reserveLoopbackPorts(t *testing.T, n int) []int {
	t.Helper()
	lns := make([]net.Listener, 0, n)
	ports := make([]int, 0, n)
	for range n {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			for _, l := range lns {
				_ = l.Close()
			}
			t.Fatalf("reserve port: %v", err)
		}
		lns = append(lns, ln)
		ports = append(ports, ln.Addr().(*net.TCPAddr).Port)
	}
	for _, l := range lns {
		_ = l.Close()
	}
	return ports
}

func writeGatewayCaddyfile(t *testing.T, path, name, dataDir string, proxyPort, dashPort, metricsPort, agentPort int, upstreamHost string) {
	t.Helper()
	content := fmt.Sprintf(`# TEST ONLY: RFC-0146 t2-internal gateway %s
{
	auto_https off
	log {
		format console
	}
	servers {
		trusted_proxies static 127.0.0.1/32 ::1/128
	}
	schild {
		profile production
		node_name %s
		data_dir %s
		dashboard 127.0.0.1:%d
		metrics 127.0.0.1:%d
		agent_api 127.0.0.1:%d
	}
}

http://:%d {
	bind 127.0.0.1
	schild
	reverse_proxy %s
}
`, name, name, dataDir, dashPort, metricsPort, agentPort, proxyPort, upstreamHost)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

type managedProc struct {
	name    string
	logPath string
	cmd     *exec.Cmd
	logFile *os.File
	done    chan struct{}
	stopped bool
}

func startProc(t *testing.T, name, logPath string, extraEnv []string, bin string, args ...string) *managedProc {
	t.Helper()
	lf, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create log %s: %v", logPath, err)
	}
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), extraEnv...)
	cmd.Stdout = lf
	cmd.Stderr = lf
	if err := cmd.Start(); err != nil {
		_ = lf.Close()
		t.Fatalf("start %s: %v", name, err)
	}
	p := &managedProc{name: name, logPath: logPath, cmd: cmd, logFile: lf, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(p.done)
	}()
	return p
}

func (p *managedProc) stop() {
	if p.stopped {
		return
	}
	p.stopped = true
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-p.done:
		case <-time.After(5 * time.Second):
			_ = p.cmd.Process.Kill()
			<-p.done
		}
	}
	_ = p.logFile.Close()
}

func waitReady(t *testing.T, rawURL, label string, timeout time.Duration) {
	t.Helper()
	client := &http.Client{Timeout: 1 * time.Second}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		resp, err := client.Get(rawURL)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("%s did not become ready at %s within %s", label, rawURL, timeout)
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, fn func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastMsg string
	for time.Now().Before(deadline) {
		ok, msg := fn()
		if ok {
			return
		}
		lastMsg = msg
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s after %s (last: %s)", desc, timeout, lastMsg)
}

type labAPIClient struct {
	base   string
	client *http.Client
	csrf   string
}

func newLabAPIClient(t *testing.T, base, user, password string) *labAPIClient {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	c := &labAPIClient{
		base:   base,
		client: &http.Client{Jar: jar, Timeout: 10 * time.Second},
	}
	var login struct {
		CSRFToken string `json:"csrf_token"`
		CSRF      string `json:"csrf"`
	}
	c.doJSON(t, http.MethodPost, "/api/v0/auth/login", map[string]any{
		"user":     user,
		"password": password,
	}, http.StatusOK, &login)
	c.csrf = login.CSRFToken
	if c.csrf == "" {
		c.csrf = login.CSRF
	}
	if c.csrf == "" {
		t.Fatalf("login returned empty CSRF token")
	}
	return c
}

func (c *labAPIClient) doJSON(t *testing.T, method, path string, body any, wantStatus int, out any) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal %s: %v", path, err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, c.base+path, r)
	if err != nil {
		t.Fatalf("new request %s: %v", path, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.csrf != "" && method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != wantStatus {
		t.Fatalf("%s %s: want status %d, got %d: %s", method, path, wantStatus, resp.StatusCode, string(raw))
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("decode %s %s: %v (body=%s)", method, path, err, string(raw))
		}
	}
}

func (c *labAPIClient) getRaw(t *testing.T, path string) []byte {
	t.Helper()
	resp, err := c.client.Get(c.base + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: status %d: %s", path, resp.StatusCode, string(raw))
	}
	return raw
}

func agentPostJSON(t *testing.T, rawURL, token string, body any) (int, string) {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, rawURL, bytes.NewReader(b))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", rawURL, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func agentGet(t *testing.T, rawURL, token string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", rawURL, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func proxyRequest(t *testing.T, rawURL, clientIP string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatalf("new proxy request: %v", err)
	}
	req.Host = "shop.example"
	req.Header.Set("X-Forwarded-For", clientIP)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("proxy GET %s: %v", rawURL, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func assertProxyStatus(t *testing.T, rawURL, clientIP string, want int) {
	t.Helper()
	got, body := proxyRequest(t, rawURL, clientIP)
	if got != want {
		t.Fatalf("proxy GET %s (XFF=%s): want %d, got %d (body=%q)", rawURL, clientIP, want, got, tailString(body, 300))
	}
}

func tailString(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[len(s)-maxBytes:]
}
