//go:build !release

package caddymodule_test

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/caddyplugin"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

func get(t *testing.T, url string) (status int, body string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

// The requests before a reload and after it count in the same counter, and what the other
// modules count is there as well.
func TestCountersOutliveAReload(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true})
	visit := func() { _ = h.Visit("GET", "/", "203.0.113.77", "", "").Body.Close() }
	visit()
	if _, err := h.Reload(); err != nil {
		t.Fatal(err)
	}
	visit()
	status, shown := get(t, "http://"+h.MetricsAddr+"/metrics")
	if status != http.StatusOK {
		t.Fatalf("GET /metrics: %d", status)
	}
	for _, want := range []string{
		"\nschild_requests_total{outcome=\"passed\"} 2\n",         // gate
		"\nschild_events_dropped_total 0\n",                       // event log
		"\nschild_rule_swaps_total 1\n",                           // waf, from before Connect
		"\nschild_baseline_protection_active 1\n",                 // waf
		"\nschild_http_requests_total{class=",                     // monitoring
		"\nschild_access_logins_total{result=\"locked_out\"} 0\n", // accesslock
	} {
		if !strings.Contains(shown, want) {
			t.Errorf("/metrics lacks %q", want)
		}
	}
	if t.Failed() {
		t.Log(shown)
	}
}

// A build without the module serves its websites, and the checks of its health stay.
func TestBuildWithoutMetrics(t *testing.T) {
	h := apptest.New(t, apptest.Options{Without: "schild.metrics"})
	if got := h.Visit("GET", "/", "203.0.113.77", "", ""); got.StatusCode != http.StatusOK {
		t.Errorf("a request without the metrics: %d", got.StatusCode)
	}
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(h.Dir, "schild.yaml")
	yaml, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	addr := apptest.FreeAddr(t)
	if err := os.WriteFile(path, []byte(strings.Replace(string(yaml), `metrics: "127.0.0.1:0"`, `metrics: "`+addr+`"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	only := map[string]modules.SchildServiceFactory{"schild.hot_path": caddyplugin.Modules()["schild.hot_path"], "schild.storage": caddyplugin.Modules()["schild.storage"], "schild.waf": caddyplugin.Modules()["schild.waf"]}
	gw, err := core.NewGateway(t.Context(), core.Options{ConfigPath: path, Modules: apptest.LoadModules(t, only)})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Stop()
	if err := gw.Start(); err != nil {
		t.Fatal(err)
	}
	if status, _ := get(t, "http://"+addr+"/metrics"); status != http.StatusNotFound {
		t.Errorf("GET /metrics: %d, want 404", status)
	}
	if status, _ := get(t, "http://"+addr+"/healthz"); status != http.StatusOK {
		t.Errorf("GET /healthz: %d", status)
	}
}
