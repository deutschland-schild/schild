package start_checks

import (
	"fmt"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/storage"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/diskbudget"
)

// budgetCheck is replaced in tests.
var budgetCheck = diskbudget.Check

// checkDiskBudget is the disk budget of ADR-0011 (contracts/storage-bounds.md
// section 2): the bounds schild keeps on storage.path must fit the file
// system, else `schild preflight` and `schild run` refuse (contract code
// config, /retention/max_size_mb). print writes the figures.
func checkDiskBudget(cfg *config.Site, dataDir string, print bool) error {
	f, err := budgetCheck(cfg, dataDir, core.WebsiteCount(cfg, dataDir))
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
