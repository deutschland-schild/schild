package start_checks

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/caddymodule" // it says what it may store
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/diskbudget"
)

// TestPreflightStorageBudget: schild preflight and schild run refuse a
// budget larger than the file system of storage.path (ADR-0011).
func TestPreflightStorageBudget(t *testing.T) {
	good := writeStandalone(t, "(schild) {\n\tschild\n}\nhttp://shop.example.de:18080 {\n\timport schild\n\treverse_proxy 127.0.0.1:9\n}\n")
	data := t.TempDir()
	if err := runPreflight([]string{"-config", good, "-data", data}); err != nil {
		t.Fatalf("default budget refused: %v", err)
	}
	prev := budgetCheck
	t.Cleanup(func() { budgetCheck = prev })
	var gotWebsites int
	budgetCheck = func(cfg *config.Site, bounds monitoring.StorageBounds, dir string, websites int) (diskbudget.Figures, error) {
		gotWebsites = websites
		// The audit's example: max_size_mb 100000 on a 20 GB disk.
		in := diskbudget.Input(cfg, bounds, websites)
		in.MaxSizeMB = 100000
		in.FSTotalBytes, in.FSAvailBytes = 20_000_000_000, 15_000_000_000
		return diskbudget.Figures{Path: dir, TotalBytes: in.FSTotalBytes, AvailBytes: in.FSAvailBytes, BudgetResult: storage.Budget(in)}, nil
	}
	t.Setenv("SCHILD_DATA_DIR", data)
	for name, check := range map[string]func() error{
		"preflight": func() error { return runPreflight([]string{"-config", good, "-data", data}) },
		"run":       func() error { _, err := BeforeRun(good, slog.Default()); return err },
	} {
		err := check()
		var ce *contract.Error
		if !errors.As(err, &ce) || ce.Code != contract.CodeConfig || ce.Pointer != "/retention/max_size_mb" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if gotWebsites != 1 {
		t.Errorf("websites %d, want 1", gotWebsites)
	}
}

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
	defaults, err := bounds("schild.yaml", "config_version: 0\n")
	if err != nil || defaults.MetricsBoundBytes(1) == 0 || defaults.RequestsMaxSizeMB != 512 || defaults.MaxTrackedWebsites != 32 {
		t.Fatalf("schild.yaml: %v, %+v", err, defaults)
	}
	for modules, want := range map[string]struct {
		metrics    bool
		requestsMB int
	}{
		`{"monitoring": {}}`: {true, 512},
		`{"monitoring": {"requests": {"max_size_mb": 64}}}`: {true, 64},
		`{"monitoring": {"requests": {"enabled": false}}}`:  {true, 0},
		`{"monitoring": {"enabled": false}}`:                {false, 0},
		`{"waf": {}}`:                                       {true, 512}, // not named, so it runs with its defaults
	} {
		b, err := bounds("caddy.json", `{"apps": {"schild": {"modules": `+modules+`}}}`)
		if err != nil || (b.MetricsBoundBytes(1) > 0) != want.metrics || b.RequestsMaxSizeMB != want.requestsMB {
			t.Errorf("%s: %v, %+v", modules, err, b)
		}
	}
	for modules, key := range map[string]string{
		`{"monitoring": {"requests": {"max_size_mb": 4097}}}`: "monitoring.requests.max_size_mb",
		`{"monitoring": {"max_size": 1}}`:                     "max_size",
	} {
		if _, err := bounds("caddy.json", `{"apps": {"schild": {"modules": `+modules+`}}}`); err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s: %v, want an error that names %s", modules, err, key)
		}
	}
}
