package impl

import (
	"os"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/host_cli"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/host_setup"
	"github.com/deutschland-schild/schild/gateway/internal/lib/buildinfo"
)

// CheckCommand is `schild check`.
var CheckCommand = command_line.Command{
	Name:  "check",
	Short: "Checks the server schild runs on, read-only",
	Long: `  schild check [--config FILE] [--dir DIR] [--keep N] [--json] [--app PATH]... [--cert GLOB]... [--caddyfile FILE]
                  [--hostname NAME] [--trigger-file FILE] [--fail-on SEVERITY] [--privileges]
      read-only server check of this host, writes a host report (0640);
      exit 0 written, 1 error, 2 usage, 3 --fail-on hit, 4 report invalid
      (schild check -h)
  schild check install [--mode auto|container|service] [--gid N] [--app PATH]... [--cert GLOB]... [--caddyfile FILE]
                       [--no-start] [--dry-run]
      as root on the host: set up the daily check and "Jetzt prüfen" as
      systemd units from this binary and run the first check; a binary
      copied out of the image is put at /usr/local/bin/schild
  schild check uninstall
      remove those units again; reports and binary stay`,
	Run: runCheckCommand,
}

// runCheckCommand is the server check. install and uninstall set up its systemd
// units; the check itself stays read only (FEAT-16).
func runCheckCommand(args []string) error {
	if len(args) > 0 && (args[0] == "install" || args[0] == "uninstall") {
		os.Exit(host_setup.Main(args[0], args[1:], buildinfo.Version))
	}
	os.Exit(host_cli.Check("schild check", args, gatewaySettings))
	return nil
}

// gatewaySettings reads the config at path, a Caddyfile or a JSON of Caddy. The check
// writes where the gateway looks.
func gatewaySettings(path string) (host_cli.GatewaySettings, error) {
	if _, err := caddy_config.LoadSettings(path); err != nil {
		return host_cli.GatewaySettings{}, err
	}
	var settings config.ServerCheckConfig
	if err := caddy_config.ModuleSettings(path, "servercheck", &settings); err != nil {
		return host_cli.GatewaySettings{}, err
	}
	settings.SetDefaults()
	if err := settings.Check(); err != nil {
		return host_cli.GatewaySettings{}, err
	}
	return host_cli.GatewaySettings{ReportDir: settings.ReportDir, KeepReports: settings.KeepReports, Caddyfile: caddy_config.CaddyfileAt(path)}, nil
}
