package start_checks

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// PreflightCommand is `schild preflight`.
var PreflightCommand = command_line.Command{
	Name: "preflight", Short: "Checks what schild run checks before it starts",
	Long: `  schild preflight [--config FILE]
      refuse test agent keys, "test" key ids and the test lab CA;
      checks the Caddyfile in ingress mode; prints the result,
      exit 1 when schild would refuse to start`,
	Run: runPreflight,
}

// runPreflight prints what schild run checks before it starts.
func runPreflight(args []string) error {
	fs := flag.NewFlagSet("preflight", flag.ExitOnError)
	cfgPath := fs.String("config", "", "schild.yaml, or a Caddy JSON with the app schild (default $SCHILD_CONFIG or /etc/schild/schild.yaml)")
	data := fs.String("data", "", "data directory (default $SCHILD_DATA_DIR or storage.path)")
	_ = fs.Parse(args)
	cfg, base, err := config_file.Load(*cfgPath)
	if err != nil {
		return err
	}
	if err := checkModules(*cfgPath, cfg); err != nil {
		return err
	}
	membership, err := membershipIn(*cfgPath)
	if err != nil {
		return err
	}
	dir := config_file.DataDir(cfg, *data)
	listener, pf, err := checkKeys(*cfgPath, cfg)
	if err != nil {
		return err
	}
	printStoredSettings(dir, base, *cfgPath)
	notes, modulesErr := localChecks(cfg, *cfgPath, dir, listener)
	for _, n := range notes {
		fmt.Printf("  %s\n", n)
	}
	ingressErr := checkCaddyfile(cfg, dir, membership, true)
	budgetErr := checkDiskBudget(*cfgPath, cfg, dir, true)
	pf.Print(os.Stdout)
	if err := pf.Err(); err != nil {
		return err
	}
	return cmp.Or(modulesErr, ingressErr, budgetErr)
}

// printStoredSettings is the preflight line about settings the dashboard
// stored that no longer fit schild.yaml (FEAT-12). It only reads, and only a
// store that exists and has this build's schema.
func printStoredSettings(dataDir string, base map[string]any, configPath string) {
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
	for _, n := range core.DroppedSettings(context.Background(), st, base, configPath) {
		fmt.Printf("  WARN      %s\n", n)
	}
}
