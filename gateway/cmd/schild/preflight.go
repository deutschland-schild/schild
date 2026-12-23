package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/preflight"
	"github.com/deutschland-schild/schild/contract/storage"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
	"github.com/deutschland-schild/schild/gateway/internal/core/diskbudget"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// cmdPreflight prints what schild run checks before it starts.
func cmdPreflight(args []string) error {
	fs := flag.NewFlagSet("preflight", flag.ExitOnError)
	cfgPath := fs.String("config", "", "schild.yaml (default $SCHILD_CONFIG or /etc/schild/schild.yaml)")
	data := fs.String("data", "", "data directory (default $SCHILD_DATA_DIR or storage.path)")
	_ = fs.Parse(args)
	cfg, base, err := config_file.Load(*cfgPath)
	if err != nil {
		return err
	}
	if err := config_file.CheckHostAgents(cfg, os.Getenv); err != nil {
		return err
	}
	dir := config_file.DataDir(cfg, *data)
	pf := preflight.Site(cfg)
	printStoredSettings(dir, base)
	ingressErr := checkIngress(cfg, dir, true)
	budgetErr := checkBudget(cfg, dir, true)
	pf.Print(os.Stdout)
	if err := pf.Err(); err != nil {
		return err
	}
	if ingressErr != nil {
		return ingressErr
	}
	return budgetErr
}

// printStoredSettings is the preflight line about settings the dashboard
// stored that no longer fit schild.yaml (FEAT-12). It only reads, and only a
// store that exists and has this build's schema.
func printStoredSettings(dataDir string, base map[string]any) {
	db := filepath.Join(dataDir, "schild.db")
	if _, err := os.Stat(db); err != nil {
		return
	}
	st, err := store.Open(db)
	if err != nil {
		if errors.Is(err, store.ErrNeedsUpgrade) {
			fmt.Printf("  note      %s is from an older release: schild run upgrades it at start and keeps a backup copy next to it\n", db)
		} else {
			fmt.Printf("  WARN      %v\n", err)
		}
		return
	}
	defer st.Close()
	for _, n := range core.DroppedSettings(context.Background(), st, base) {
		fmt.Printf("  WARN      %s\n", n)
	}
}

// budgetCheck is replaced in tests.
var budgetCheck = diskbudget.Check

// checkBudget is the disk budget of ADR-0011 (contracts/storage-bounds.md
// section 2): the bounds schild keeps on storage.path must fit the file
// system, else `schild preflight` and `schild run` refuse (contract code
// config, /retention/max_size_mb). print writes the figures.
func checkBudget(cfg *config.Site, dataDir string, print bool) error {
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
