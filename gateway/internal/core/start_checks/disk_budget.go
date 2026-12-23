package start_checks

import (
	"fmt"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/storage"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
	"github.com/deutschland-schild/schild/gateway/internal/core/diskbudget"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// budgetCheck is replaced in tests.
var budgetCheck = diskbudget.Check

// checkDiskBudget is the disk budget of ADR-0011 (contracts/storage-bounds.md
// section 2): the bounds schild keeps on storage.path must fit the file
// system, else `schild preflight` and `schild run` refuse (contract code
// config, /retention/max_size_mb). path is the config that holds cfg. print writes the
// figures.
func checkDiskBudget(path string, cfg *config.Site, dataDir string, print bool) error {
	bounds, err := monitoringBounds(path)
	if err != nil {
		return fmt.Errorf("preflight: %w", err)
	}
	f, err := budgetCheck(cfg, bounds, dataDir, core.WebsiteCount(cfg, dataDir))
	if err != nil {
		if print {
			fmt.Printf("  note      storage budget not checked: %v\n", err)
		}
		return nil
	}
	if print {
		state := "ok      "
		switch f.Verdict {
		case storage.BudgetHint:
			state = "WARN    "
		case storage.BudgetError:
			state = "REFUSE  "
		}
		fmt.Printf("  %s  storage budget %s (used %s) on %s: total %s, available %s, reserve %s\n", state,
			diskbudget.MiB(f.BudgetBytes), diskbudget.MiB(f.UsedBytes), f.Path, diskbudget.MiB(f.TotalBytes), diskbudget.MiB(f.AvailBytes), diskbudget.MiB(f.ReserveBytes))
		if f.Verdict == storage.BudgetHint {
			fmt.Println("            filling the bounds would leave less than the reserve available (hint storage_budget)")
		}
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
	if runs, err := config_file.RunsModule(path, "monitoring"); err != nil || !runs {
		return none, err
	}
	if err := config_file.ModuleSettings(path, "monitoring", m); err != nil {
		return none, err
	}
	m.SetDefaults()
	if err := m.Check(); err != nil {
		return none, err
	}
	return m.StorageBounds(), nil
}
