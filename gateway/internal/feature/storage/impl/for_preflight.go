package impl

import (
	"context"
	"fmt"
	"io"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/storage"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/preflight"
	storage_config "github.com/deutschland-schild/schild/gateway/internal/feature/storage/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/diskbudget"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
)

// budgetCheck is replaced in tests.
var budgetCheck = diskbudget.Check

// PreflightChecks are the settings of the retention people changed, and the space on the disk.
// No service exists before a start, so the factory asks for them.
func PreflightChecks() preflight.Checks {
	return preflight.Checks{StoredSettings: droppedRetention, DiskSpace: checkDiskBudgetBeforeStart}
}

// droppedRetention does not need the config: which settings are valid does not depend on it.
func droppedRetention(ctx context.Context, _ string, rows preflight.StoredRows) []string {
	if err := retention.CheckStored(ctx, rows); err != nil {
		return []string{err.Error()}
	}
	return nil
}

// checkDiskBudgetBeforeStart is the disk budget of ADR-0011 (contracts/storage-bounds.md
// section 2): the bounds schild keeps on storage.path must fit the file
// system, else `schild preflight` and `schild run` refuse (contract code
// config, /retention/max_size_mb). path is the config that holds cfg. out gets the
// figures.
func checkDiskBudgetBeforeStart(out io.Writer, path string, cfg *config.Site, dataDir string) error {
	bounds, err := monitoringBounds(path)
	if err != nil {
		return fmt.Errorf("preflight: %w", err)
	}
	tempSpace, err := tempSpaceBytes(path)
	if err != nil {
		return fmt.Errorf("preflight: %w", err)
	}
	var own storage_config.StorageConfig
	if err := caddy_config.ModuleSettings(path, "storage", &own); err != nil {
		return fmt.Errorf("preflight: %w", err)
	}
	own.SetDefaults()
	if err := own.Check(); err != nil {
		return fmt.Errorf("preflight: %w", err)
	}
	f, err := budgetCheck(tempSpace, own.Retention.MaxSizeMB, bounds, dataDir, caddy_config.WebsiteCount(cfg, dataDir))
	if err != nil {
		fmt.Fprintf(out, "  note      storage budget not checked: %v\n", err)
		return nil
	}
	state := "ok      "
	switch f.Verdict {
	case storage.BudgetHint:
		state = "WARN    "
	case storage.BudgetError:
		state = "REFUSE  "
	}
	fmt.Fprintf(out, "  %s  storage budget %s (used %s) on %s: total %s, available %s, reserve %s\n", state,
		diskbudget.MiB(f.BudgetBytes), diskbudget.MiB(f.UsedBytes), f.Path, diskbudget.MiB(f.TotalBytes), diskbudget.MiB(f.AvailBytes), diskbudget.MiB(f.ReserveBytes))
	if f.Verdict == storage.BudgetHint {
		fmt.Fprintln(out, "            filling the bounds would leave less than the reserve available (hint storage_budget)")
	}
	if err := f.Err(); err != nil {
		return fmt.Errorf("preflight: %w", err)
	}
	return nil
}

// monitoringBounds is what the monitoring may store with the config at path. No gateway
// runs yet, so a factory of the build answers, filled as Caddy will fill it.
func monitoringBounds(path string) (monitoring.StorageBounds, error) {
	var none monitoring.StorageBounds
	m, ok := caddymodule.Modules()["schild.monitoring"].(monitoring.PlansStorage)
	if !ok {
		return none, nil // a build without the module
	}
	if err := caddy_config.ModuleSettings(path, "monitoring", m); err != nil {
		return none, err
	}
	m.SetDefaults()
	if err := m.Check(); err != nil {
		return none, err
	}
	return m.StorageBounds(), nil
}

// tempSpaceBytes is monitoringBounds for the bodies of requests.
func tempSpaceBytes(path string) (int64, error) {
	m, ok := caddymodule.Modules()["schild.hot_path"].(hot_path.PlansTempSpace)
	if !ok {
		return 0, nil // a build without the module
	}
	if err := caddy_config.ModuleSettings(path, "hot_path", m); err != nil {
		return 0, err
	}
	m.SetDefaults()
	if err := m.Check(); err != nil {
		return 0, err
	}
	return m.TempSpaceBytes(), nil
}
