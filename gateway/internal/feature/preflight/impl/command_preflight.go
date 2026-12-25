package impl

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/feature/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// PreflightCommand is `schild preflight`.
var PreflightCommand = command_line.Command{
	Name: "preflight", Short: "Checks what schild run checks before it starts",
	Long: `  schild preflight [--config FILE]
      refuse test agent keys, "test" key ids and the test lab CA;
      checks the Caddyfile; prints the result,
      exit 1 when schild would refuse to start`,
	Run: runPreflight,
}

// runPreflight prints what schild run checks before it starts.
func runPreflight(args []string) error {
	fs := flag.NewFlagSet("preflight", flag.ExitOnError)
	cfgPath := fs.String("config", "", "Caddyfile of schild, or a Caddy JSON with the app schild (default $SCHILD_CONFIG or /etc/schild/Caddyfile)")
	data := fs.String("data", "", "data directory (default $SCHILD_DATA_DIR or data_dir)")
	_ = fs.Parse(args)
	settings, err := caddy_config.LoadSettings(*cfgPath)
	if err != nil {
		return err
	}
	loaded, err := caddy_config.CheckModules(*cfgPath, settings)
	if err != nil {
		return err
	}
	dir := settings.DataDirectory(*data)
	modules := checksOfModules()
	report, err := checkKeys(modules, *cfgPath)
	if err != nil {
		return err
	}
	printStoredSettings(dir, *cfgPath)
	notes, modulesErr := localChecks(modules, settings.HealthListen, *cfgPath, dir)
	for _, n := range notes {
		fmt.Fprintf(os.Stdout, "  %s\n", n)
	}
	ingressErr := caddy_config.CheckCaddyfileBeforeStart(os.Stdout, caddy_config.CaddyfileAt(*cfgPath), dir, loaded)
	budgetErr := checkDiskSpace(os.Stdout, modules, *cfgPath, dir)
	report.Print(os.Stdout)
	if err := report.Err(); err != nil {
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
		fmt.Fprintf(os.Stdout, "  note      %s is from an older release: schild run upgrades it at start and keeps a backup copy next to it\n", storage.DatabasePath(dataDir))
		return
	case err != nil:
		fmt.Fprintf(os.Stdout, "  WARN      %v\n", err)
		return
	}
	defer st.Close()
	for _, n := range preflight.DroppedSettings(context.Background(), st, caddymodule.Modules(), configPath) {
		fmt.Fprintf(os.Stdout, "  WARN      %s\n", n)
	}
}
