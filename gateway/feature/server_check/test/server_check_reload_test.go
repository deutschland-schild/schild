//go:build !release

package test

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/preflight"
	"github.com/deutschland-schild/schild/contract/testkeys"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard/dashboardtest"
	"github.com/deutschland-schild/schild/gateway/feature/server_check/server_checktest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	"github.com/deutschland-schild/schild/gateway/internal/core"
)

// TestReloadOfTheServerCheck (RFC-0153): a reload takes over the server check, its
// agents and the address of the agent listener included. The certificate the
// agents pinned and the wrong enrolments counted outlive it, and a config that
// is refused changes no agent.
func TestReloadOfTheServerCheck(t *testing.T) {
	t.Setenv(server_checktest.AllowAgentsEnv, "1")
	t.Setenv(preflight.OverrideEnv, "1") // the key of the agent is TEST ONLY
	addr, moved := apptest.FreeAddr(t), apptest.FreeAddr(t)
	k := testkeys.Get("agent-a")
	section := func(addr, key string) string {
		return fmt.Sprintf(`{"report_dir": %q, "agents": {"enabled": true, "listen": %q, "keys": [%s]}}`, t.TempDir(), addr, key)
	}
	agent := func(revoked bool) string {
		return fmt.Sprintf(`{"keyid": %q, "public_key": %q, "revoked": %v}`, k.KeyID, k.Public, revoked)
	}
	first, withKey, revoked := section(addr, ""), section(addr, agent(false)), section(moved, agent(true))
	h := apptest.New(t, apptest.Options{Listeners: true, ModuleSettings: map[string]string{"server_check": first}})
	reload := func(settings string) error {
		t.Helper()
		h.ModuleSettings = map[string]string{"server_check": settings}
		_, err := h.Reload()
		return err
	}
	// call sends a wrong enrolment on a connection of its own, and returns the
	// status and the pin of the certificate.
	call := func(addr string) (int, string) {
		t.Helper()
		c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
		resp, err := c.Post("https://"+addr+"/v0/agent/enrol", "application/json", bytes.NewReader([]byte("junk")))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		sum := sha256.Sum256(resp.TLS.PeerCertificates[0].Raw)
		return resp.StatusCode, "sha256:" + hex.EncodeToString(sum[:])
	}
	agents := func() string {
		t.Helper()
		as, err := serverCheck(h).Agents(t.Context(), "")
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, a := range as {
			out = append(out, a.KeyID+" "+a.Status)
		}
		return strings.Join(out, ",")
	}

	_, pin := call(addr)
	code := 0
	for range 12 {
		code, _ = call(addr)
	}
	if code != http.StatusTooManyRequests {
		t.Fatalf("12 wrong enrolments: %d, want 429", code)
	}

	// Refused for another setting: the agent of the file is not enrolled.
	node := h.Settings.NodeName
	h.Settings.NodeName = "another-name"
	if err := reload(withKey); err == nil || !strings.Contains(err.Error(), "node_name") {
		t.Fatalf("reload with a setting only a start reads: %v", err)
	}
	h.Settings.NodeName = node
	if got := agents(); got != "" {
		t.Errorf("a refused config enrolled %s", got)
	}

	before := serverCheck(h)
	if err := reload(withKey); err != nil {
		t.Fatal(err)
	}
	if serverCheck(h) == before {
		t.Fatal("the reload kept the instance of the config before")
	}
	if got := agents(); got != k.KeyID+" enrolled" {
		t.Errorf("agents after the reload: %q", got)
	}
	if code, now := call(addr); code != http.StatusTooManyRequests || now != pin {
		t.Errorf("after the reload: %d, want 429; pin %s, want %s", code, now, pin)
	}

	if err := reload(revoked); err != nil {
		t.Fatal(err)
	}
	if got := agents(); got != k.KeyID+" revoked" {
		t.Errorf("agents after the key was revoked: %q", got)
	}
	if code, now := call(moved); code != http.StatusTooManyRequests || now != pin {
		t.Errorf("at the new address: %d, want 429; pin %s, want %s", code, now, pin)
	}
	if c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true}); err == nil {
		_ = c.Close()
		t.Error("the old address still answers")
	}

	if err := reload(`{}`); err != nil {
		t.Fatal(err)
	}
	if c, err := tls.Dial("tcp", moved, &tls.Config{InsecureSkipVerify: true}); err == nil {
		_ = c.Close()
		t.Error("the agent listener runs without agents in the config")
	}
	h.Login()
	if code, b := h.API("GET", "/hosts", nil); code != 200 || !strings.Contains(string(b), `"id":"local"`) {
		t.Errorf("the server check itself is on by default: %d %s", code, b)
	}
}

// TestReloadRefusesHostAgents (ADR-0012): a reload does not switch on what a
// start refuses.
func TestReloadRefusesHostAgents(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true})
	h.ModuleSettings = map[string]string{"server_check": `{"agents": {"enabled": true, "listen": "127.0.0.1:8790"}}`}
	if _, err := h.Reload(); err == nil || !strings.Contains(err.Error(), "not part of this version") {
		t.Fatalf("a reload with agents: %v", err)
	}
}

// TestMonitoringNamesTheSystemOfTheReport: the monitoring reads the system of
// this server from the report of the server check.
func TestMonitoringNamesTheSystemOfTheReport(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "reports")
	writeGatewayCheckReport(t, dir, "web-1", "11111111-2222-4333-8444-777777777777")
	h := apptest.New(t, apptest.Options{ModuleSettings: serverCheckOn(dir)})
	m := apptest.MonitorOf(h.Gateway)
	// The first sample may come before the server check has read the reports. The
	// monitoring asks again after 10 s.
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		m.Sample(time.Now())
		if o := m.Snapshot(time.Now()).OS; o != nil && o.Source == "host_report" {
			break
		}
	}
	if o := m.Snapshot(time.Now()).OS; o == nil || o.Name != "Debian GNU/Linux 12 (bookworm)" || o.Source != "host_report" {
		t.Errorf("the system of this server: %+v", o)
	}
}

// TestWithoutTheServerCheckModule: a build without the module has no Server
// card and no report for the monitoring. The group leaves the accepted findings
// alone: they are not taken for a key of the store, whose absence here would
// remove them on every gateway.
func TestWithoutTheServerCheckModule(t *testing.T) {
	apptest.Parallel(t)
	g := group_of_gateways.NewGroup(t, "web-1")[0]
	g.Start(t)
	if ids := group_of_gateways.StateOf(g.H).SharedThingIDs()["settings"]; !slices.Contains(ids, "host_accepted") {
		t.Fatalf("the group does not share the accepted findings: %v", ids)
	}
	if group_of_gateways.StateOf(g.H).SharesStoreKey("host_accepted") || !group_of_gateways.StateOf(g.H).SharesStoreKey("future_feature_v1") {
		t.Error("a build without the module takes the accepted findings for a key of the store")
	}
	if err := g.H.Stop(); err != nil {
		t.Fatal(err)
	}
	gw, err := core.NewGateway(t.Context(), g.H.CoreOptions(apptest.NeededModules(t, "schild.cluster")))
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Stop()
	if s := apptest.ModuleOf[*dashboardtest.DashboardService](gw).Overview(t.Context()).Servers; s != nil {
		t.Errorf("Server card without the module: %+v", s)
	}
	if o := apptest.MonitorOf(gw).Snapshot(time.Now()).OS; o != nil && o.Source != "uname" {
		t.Errorf("a report without the module: %+v", o)
	}
	if ids := group_of_gateways.StateAlone(gw).SharedThingIDs()["settings"]; slices.Contains(ids, "host_accepted") {
		t.Error("the group shares accepted findings nobody stores")
	}
}
