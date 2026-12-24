package for_preflight_test

import (
	"errors"
	"log/slog"
	"testing"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/storage"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_commands"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/caddymodule" // it says what it may store
	"github.com/deutschland-schild/schild/gateway/internal/feature/preflight/impl"
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/storage/caddymodule" // it brings the check
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/diskbudget"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/for_preflight"
)

// TestPreflightStorageBudget: schild preflight and schild run refuse a
// budget larger than the file system of storage.path (ADR-0011).
func TestPreflightStorageBudget(t *testing.T) {
	good := test_commands.WriteStandalone(t, "(schild) {\n\tschild\n}\nhttp://shop.example.de:18080 {\n\timport schild\n\treverse_proxy 127.0.0.1:9\n}\n")
	data := t.TempDir()
	if err := impl.PreflightCommand.Run([]string{"-config", good, "-data", data}); err != nil {
		t.Fatalf("default budget refused: %v", err)
	}
	prev := *for_preflight.BudgetCheck
	t.Cleanup(func() { *for_preflight.BudgetCheck = prev })
	var gotWebsites int
	*for_preflight.BudgetCheck = func(cfg *config.Site, bounds monitoring.StorageBounds, dir string, websites int) (diskbudget.Figures, error) {
		gotWebsites = websites
		// The audit's example: max_size_mb 100000 on a 20 GB disk.
		in := diskbudget.Input(cfg, bounds, websites)
		in.MaxSizeMB = 100000
		in.FSTotalBytes, in.FSAvailBytes = 20_000_000_000, 15_000_000_000
		return diskbudget.Figures{Path: dir, TotalBytes: in.FSTotalBytes, AvailBytes: in.FSAvailBytes, BudgetResult: storage.Budget(in)}, nil
	}
	t.Setenv("SCHILD_DATA_DIR", data)
	for name, check := range map[string]func() error{
		"preflight": func() error { return impl.PreflightCommand.Run([]string{"-config", good, "-data", data}) },
		"run":       func() error { _, err := impl.BeforeRun(good, slog.Default()); return err },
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
