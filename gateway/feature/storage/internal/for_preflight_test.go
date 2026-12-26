package internal_test

import (
	"errors"
	"io"
	"testing"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/storage"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring"
	_ "github.com/deutschland-schild/schild/gateway/feature/monitoring/caddymodule" // it says what it may store
	"github.com/deutschland-schild/schild/gateway/feature/storage/caddymodule"
	"github.com/deutschland-schild/schild/gateway/feature/storage/internal"
	"github.com/deutschland-schild/schild/gateway/feature/storage/internal/diskbudget"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_commands"
)

// TestPreflightStorageBudget: the check before a start refuses a budget larger than the file
// system of data_dir (ADR-0011).
func TestPreflightStorageBudget(t *testing.T) {
	good := test_commands.WriteStandalone(t, "(schild) {\n\tschild\n}\nhttp://shop.example.de:18080 {\n\timport schild\n\treverse_proxy 127.0.0.1:9\n}\n")
	data := t.TempDir()
	check := new(caddymodule.StorageServiceFactory).PreflightChecks().DiskSpace
	if err := check(io.Discard, good, data); err != nil {
		t.Fatalf("default budget refused: %v", err)
	}
	prev := *internal.BudgetCheck
	t.Cleanup(func() { *internal.BudgetCheck = prev })
	var gotWebsites int
	*internal.BudgetCheck = func(tempSpace int64, _ int, bounds monitoring.StorageBounds, dir string, websites int) (diskbudget.Figures, error) {
		gotWebsites = websites
		// The audit's example: max_size_mb 100000 on a 20 GB disk.
		in := diskbudget.Input(tempSpace, 100000, bounds, websites)
		in.FSTotalBytes, in.FSAvailBytes = 20_000_000_000, 15_000_000_000
		return diskbudget.Figures{Path: dir, TotalBytes: in.FSTotalBytes, AvailBytes: in.FSAvailBytes, BudgetResult: storage.Budget(in)}, nil
	}
	var refused *contract.Error
	if err := check(io.Discard, good, data); !errors.As(err, &refused) || refused.Code != contract.CodeConfig || refused.Pointer != "/retention/max_size_mb" {
		t.Errorf("a budget larger than the disk: %v", err)
	}
	if gotWebsites != 1 {
		t.Errorf("websites %d, want 1", gotWebsites)
	}
}
