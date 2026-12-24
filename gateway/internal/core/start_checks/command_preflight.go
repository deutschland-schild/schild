package start_checks

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/diskbudget"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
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
	cfg, _, err := config_file.Load(*cfgPath)
	if err != nil {
		return err
	}
	loaded, err := caddy_config.CheckModules(*cfgPath, cfg)
	if err != nil {
		return err
	}
	dir := config_file.DataDir(cfg, *data)
	listener, pf, err := checkKeys(*cfgPath, cfg)
	if err != nil {
		return err
	}
	printStoredSettings(dir, *cfgPath)
	notes, modulesErr := localChecks(cfg, *cfgPath, dir, listener)
	for _, n := range notes {
		fmt.Printf("  %s\n", n)
	}
	ingressErr := caddy_config.CheckCaddyfileBeforeStart(os.Stdout, cfg, dir, loaded)
	budgetErr := diskbudget.CheckBeforeStart(os.Stdout, budgetCheck, *cfgPath, cfg, dir)
	pf.Print(os.Stdout)
	if err := pf.Err(); err != nil {
		return err
	}
	return cmp.Or(modulesErr, ingressErr, budgetErr)
}

// printStoredSettings is the preflight line about settings the dashboard
// stored that no longer fit the configuration (FEAT-12). It only reads, and only a
// store that exists and has this build's schema.
func printStoredSettings(dataDir, configPath string) {
	st, err := storage.OpenForReading(dataDir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return
	case errors.Is(err, store.ErrNeedsUpgrade):
		fmt.Printf("  note      %s is from an older release: schild run upgrades it at start and keeps a backup copy next to it\n", storage.DatabasePath(dataDir))
		return
	case err != nil:
		fmt.Printf("  WARN      %v\n", err)
		return
	}
	defer st.Close()
	for _, n := range core.DroppedSettings(context.Background(), st, configPath) {
		fmt.Printf("  WARN      %s\n", n)
	}
}
