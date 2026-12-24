// Package ingress_command is `schild ingress validate`: whether the Caddyfile is one schild
// takes, and what the user schild runs as may read and write. Nothing here changes anything on
// the host.
package ingress_command

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
)

// IngressCommand is `schild ingress validate`.
//
// TODO (RFC-0153): to be dropped. What schild validate and schild preflight do
// not check comes back in feature/setup_wizard, if it is needed.
var IngressCommand = command_line.Command{
	Name: "ingress", Short: "Checks the Caddyfile of schild",
	Long: `  schild ingress validate [--config FILE] [--adapt-only]
      check schild.yaml and the Caddyfile of ingress.caddyfile without
      starting: stock Caddyfile adapter, schild directive on every site
      that reaches a backend; then, as the current user: data directory,
      certificate storage, Caddy provisioning, log files and sockets of
      the Caddyfile (--adapt-only: the Caddyfile only); exit 1 on REFUSE`,
	Run: runIngress,
}

func runIngress(args []string) error {
	if len(args) > 0 && args[0] == "reload" {
		return errors.New("ingress: schild ingress reload is gone, use schild reload")
	}
	if len(args) > 0 && args[0] == "load" {
		return errors.New("ingress: schild ingress load is gone: write the Caddyfile that ingress.caddyfile names, then run schild reload")
	}
	if len(args) == 0 || args[0] != "validate" {
		return errors.New("ingress: schild ingress validate [--config FILE] [--adapt-only]")
	}
	fs := flag.NewFlagSet("ingress validate", flag.ExitOnError)
	cfgPath := fs.String("config", "", "schild.yaml (default $SCHILD_CONFIG or /etc/schild/schild.yaml)")
	data := fs.String("data", "", "data directory (default $SCHILD_DATA_DIR or storage.path; only for the default storage root)")
	adaptOnly := fs.Bool("adapt-only", false, "check the Caddyfile only: no Caddy provisioning, no look at the certificate storage, log files and sockets (for machines without the server's files)")
	_ = fs.Parse(args[1:])
	cfg, _, err := config_file.Load(*cfgPath)
	if err != nil {
		return err
	}
	fmt.Printf("schild.yaml: valid (profile %s)\n", cfg.Profile)
	if !cfg.CaddyIngress() {
		return errors.New("ingress validate: schild.yaml has no ingress.caddyfile")
	}
	loaded, err := caddy_config.LoadModules(*cfgPath)
	if err != nil {
		return err
	}
	dataDir := config_file.DataDir(cfg, *data)
	ing, note, err := caddy_config.CheckCaddyfileForCommand(cfg, dataDir, loaded)
	if note != "" {
		fmt.Printf("  NOTE      %s\n", note)
	}
	caddy_config.PrintCaddyfileFindings(os.Stdout, cfg, ing, err)
	if err != nil {
		return command_line.Reported(err)
	}
	if *adaptOnly {
		// For machines without the server's files: the Caddyfile only. No
		// look at the data directory or the certificate storage, no
		// provisioning, no file access.
		fmt.Println("caddy provisioning: skipped (--adapt-only)")
		fmt.Println("not checked: data directory, certificate storage, log files and sockets (run without --adapt-only where schild runs, as the user it runs as)")
		fmt.Println("result: PASS (Caddyfile)")
		return nil
	}
	if err := validateStorage(ing, dataDir); err != nil {
		return err
	}
	if err := validateProvisioning(ing, dataDir); err != nil {
		return err
	}
	return validateFileAccess(ing, dataDir)
}

// refuse prints the result of a refusal. consequence says what it means; not every
// finding keeps schild from starting.
func refuse(what, consequence string, problems []string) error {
	fmt.Printf("result: REFUSE (%s); %s\n", what, consequence)
	return command_line.Reported(fmt.Errorf("ingress validate: %s; %s", strings.Join(problems, "; "), consequence))
}

// validateStorage checks where gateway.lock and the databases go, and where the
// certificate storage is: after a Caddy swap a copy of Caddy's. Both are checked
// before the first line of the verdict, so one run names every chown.
func validateStorage(ing *caddy_config.Ingress, dataDir string) error {
	var problems []string
	what, consequence := "certificate storage", ""
	if p := dataDirAccess(dataDir); p != "" {
		problems = append(problems, p)
		what, consequence = "data directory", "schild would not start"
		fmt.Printf("  REFUSE    %s; schild keeps its lock and databases there and would not start. Give it to the user schild runs as: %s\n", p, ownerCommand(dataDir))
	}
	if ing.StorageRoot != "" {
		st := storageAccess(ing.StorageRoot)
		// In a container the storage is part of the data volume: one chown
		// for the volume, as the documented copy command does.
		target := ing.StorageRoot
		if os.Geteuid() != 0 && readUnitSandbox().None && below(target, dataDir) {
			target = dataDir
		}
		for _, f := range st.findings() {
			problems = append(problems, f.Text)
			if consequence == "" {
				consequence = f.Consequence
			}
			fix := f.Fix
			if fix == "" {
				fix = "Give it to the user schild runs as: " + ownerCommand(target)
			}
			fmt.Printf("  REFUSE    %s: %s. %s\n", f.Text, f.Consequence, fix)
		}
		if len(problems) == 0 {
			n, _ := storedCertificates(ing.StorageRoot)
			switch {
			case n == 0:
				fmt.Printf("certificates: none in %s yet; schild obtains what the Caddyfile asks for at start\n", ing.StorageRoot)
			case os.Geteuid() == 0:
				fmt.Printf("certificates: %d in %s, reused at start\n", n, ing.StorageRoot)
			default:
				fmt.Printf("certificates: %d in %s, readable and writable for this user, reused at start\n", n, ing.StorageRoot)
			}
		}
	}
	if len(problems) > 0 {
		return refuse(what, consequence, problems)
	}
	return nil
}

// validateProvisioning lets Caddy build the config, without running it.
func validateProvisioning(ing *caddy_config.Ingress, dataDir string) error {
	// The temporary directory of the provisioning: the system's, else the
	// data directory, which was just checked (read-only container).
	if err := caddy_config.ValidateIngress(ing, dataDir); err != nil {
		fmt.Printf("  REFUSE    caddy: %v\n", err)
		return refuse("Caddy provisioning", "schild would not start", []string{"caddy: " + err.Error()})
	}
	fmt.Printf("caddy provisioning: valid (caddy %s)\n", caddymodule.CaddyVersion())
	// Caddy takes a DNS provider without a token; the first order would
	// find out.
	if bad := caddy_config.DNSTokenProblems(ing.JSON); len(bad) > 0 {
		for _, p := range bad {
			fmt.Printf("  REFUSE    %s\n", p)
		}
		return refuse("DNS provider", "schild would start, serve the certificates it holds and obtain or renew none that needs this token", bad)
	}
	return nil
}

// validateFileAccess checks for this user what the Caddyfile needs from the file
// system: provisioning opens no log file and dials no backend. It is the last check and
// prints the result.
func validateFileAccess(ing *caddy_config.Ingress, dataDir string) error {
	problems, warnings := fileAccess(os.Stdout, ing.JSON, dataDir)
	if len(problems) > 0 {
		return refuse("file access", "schild would not start", problems)
	}
	warnings += len(ing.Check.Warnings)
	if os.Geteuid() == 0 {
		fmt.Println("file access: checked as root, which may do everything; check as the service user: sudo -u schild schild ingress validate")
		warnings++
	} else {
		fmt.Println("file access: ok for this user")
	}
	if warnings > 0 {
		fmt.Printf("result: PASS with warnings (%d, see the lines above)\n", warnings)
	} else {
		fmt.Println("result: PASS")
	}
	return nil
}
