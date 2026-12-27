package internal

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/feature/monitoring"
	_ "github.com/deutschland-schild/schild/gateway/feature/monitoring/caddymodule" // it says what it may store
)

// TestMonitoringBounds: before a gateway runs, the budget counts what the monitoring of the
// config may store. Settings it cannot run with are refused, not taken for none.
func TestMonitoringBounds(t *testing.T) {
	dir := t.TempDir()
	bounds := func(name, text string) (monitoring.StorageBounds, error) {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return monitoringBounds(path)
	}
	defaults, err := bounds("Caddyfile", "http://a.example {\n\trespond ok\n}\n")
	if err != nil || defaults.MetricsBoundBytes(1) == 0 || defaults.RequestsMaxSizeMB != 512 || defaults.MaxTrackedWebsites != 32 {
		t.Fatalf("without settings: %v, %+v", err, defaults)
	}
	for modules, want := range map[string]struct {
		metrics    bool
		requestsMB int
	}{
		`{"monitoring": {}}`: {true, 512},
		`{"monitoring": {"requests": {"max_size": 67108864}}}`: {true, 64},
		`{"monitoring": {"requests": {"enabled": false}}}`:     {true, 0},
		`{"monitoring": {"enabled": false}}`:                   {false, 0},
		`{"waf": {}}`:                                          {true, 512}, // not named, so it runs with its defaults
	} {
		b, err := bounds("caddy.json", `{"apps": {"schild": {"modules": `+modules+`}}}`)
		if err != nil || (b.MetricsBoundBytes(1) > 0) != want.metrics || b.RequestsMaxSizeMB != want.requestsMB {
			t.Errorf("%s: %v, %+v", modules, err, b)
		}
	}
	for modules, key := range map[string]string{
		`{"monitoring": {"requests": {"max_size": 4294967297}}}`: "monitoring.requests.max_size",
		`{"monitoring": {"max_size": 1}}`:                        "max_size",
	} {
		if _, err := bounds("caddy.json", `{"apps": {"schild": {"modules": `+modules+`}}}`); err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s: %v, want an error that names %s", modules, err, key)
		}
	}
}
