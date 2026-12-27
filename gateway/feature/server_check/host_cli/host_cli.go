// Package host_cli is the command line of the server check (FEAT-16) shared by
// both binaries: `schild check` on the gateway host and the whole
// `schild-agent` binary on app VMs (check, enrol, init, run, once, status).
//
// It must not import the proxy (Caddy, Coraza, the WAF, the dashboard):
// schild-agent links only this package, feature/server_check/internal/host_check,
// feature/server_check/internal/host_agent and the contract module. cmd/schild-agent's test
// fails when a proxy package shows up in its dependencies.
package host_cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	hc "github.com/deutschland-schild/schild/contract/hostcheck"
	"github.com/deutschland-schild/schild/gateway/feature/server_check/internal/host_agent"
	"github.com/deutschland-schild/schild/gateway/feature/server_check/internal/host_check"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
	"github.com/deutschland-schild/schild/gateway/internal/lib/buildinfo"
)

// Exit codes of `schild check` and `schild-agent check` (documented in
// gateway/README.md).
const (
	exitCheckOK      = 0 // report written (or printed); findings do not change this
	exitCheckError   = 1 // could not write the report, bad config
	exitCheckUsage   = 2 // bad flags
	exitCheckFailOn  = 3 // --fail-on: an open finding at or above the given severity
	exitCheckInvalid = 4 // the report failed the contract (a bug in a check); nothing written
)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// GatewaySettings is what a check takes from the config of the gateway on this host.
// Empty fields mean the defaults.
type GatewaySettings struct {
	ReportDir   string
	KeepReports int
	Caddyfile   string
}

// CaddyfileOfConfig takes the config at path as the Caddyfile, unless it is a JSON of Caddy. It
// reads no settings: only Caddy can read them, which schild-agent does not have.
func CaddyfileOfConfig(path string) (GatewaySettings, error) {
	if _, err := os.Stat(path); err != nil {
		return GatewaySettings{}, err
	}
	if strings.EqualFold(filepath.Ext(path), ".json") {
		return GatewaySettings{}, nil
	}
	return GatewaySettings{Caddyfile: path}, nil
}

// Check is `schild check` and `schild-agent check` (prog is the command name
// in messages): run every check once, read-only, and write the host report
// (or print it with --json). settings reads the config of the gateway, when there is one.
// It returns the process exit code.
func Check(prog string, args []string, settings func(path string) (GatewaySettings, error)) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "Caddyfile of the gateway, with report_dir and keep_reports of the module server_check (optional; default $SCHILD_CONFIG or /etc/schild/Caddyfile when it exists)")
	dir := fs.String("dir", "", "report directory (default server_check.report_dir or "+host_check.DefaultReportDir+")")
	keep := fs.Int("keep", 0, "reports to keep in the directory (default server_check.keep_reports or 30)")
	asJSON := fs.Bool("json", false, "print the report to stdout instead of writing a file")
	failOn := fs.String("fail-on", "", "exit 3 when an open finding has this severity or higher (low, medium, high, critical)")
	hostname := fs.String("hostname", "", "host name in the report (default: the system host name)")
	trigger := fs.String("trigger-file", os.Getenv("SCHILD_HOST_CHECK_TRIGGER"), "request file of \"Jetzt prüfen\" to remove when the run starts")
	privileges := fs.Bool("privileges", false, "print what each check reads and the rights it needs, then exit")
	caddyfile := fs.String("caddyfile", "", "schild's Caddyfile for the logrotate cross-check of its log files (default: the config)")
	var apps, certs multiFlag
	fs.Var(&apps, "app", "application path to inventory (WordPress, TYPO3, Laravel, Nextcloud); repeatable; nothing else is searched")
	fs.Var(&certs, "cert", "certificate file glob of the sites (repeatable; default: Let's Encrypt and Caddy stores)")
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return exitCheckUsage
	}
	if *privileges {
		host_check.PrintPrivileges(os.Stdout)
		return exitCheckOK
	}
	if *failOn != "" && host_check.SeverityRank(*failOn) < 1 {
		fmt.Fprintln(os.Stderr, prog+": --fail-on low|medium|high|critical")
		return exitCheckUsage
	}
	// First of all, before anything can fail: a request file left behind
	// would make schild-check.path start this unit again and again.
	if *trigger != "" {
		_ = os.Remove(*trigger)
	}
	reportDir, keepN, caddy := host_check.DefaultReportDir, 30, ""
	path := *cfgPath
	if path == "" {
		path = os.Getenv(gateway_settings.ConfigPathEnv)
	}
	if path == "" {
		if _, err := os.Stat(gateway_settings.DefaultConfigPath); err == nil {
			path = gateway_settings.DefaultConfigPath
		}
	}
	if path != "" {
		set, err := settings(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, prog+":", err)
			return exitCheckError
		}
		caddy = set.Caddyfile
		if set.ReportDir != "" {
			reportDir = set.ReportDir
		}
		if set.KeepReports > 0 {
			keepN = set.KeepReports
		}
	}
	if *dir != "" {
		reportDir = *dir
	}
	if *keep > 0 {
		keepN = *keep
	}
	if *caddyfile != "" {
		caddy = *caddyfile
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	// The newest kept report gives logs.large_file its growth per day.
	r := host_check.Run(ctx, host_check.OSEnv{}, host_check.Options{Role: hc.RoleGateway, Hostname: *hostname, SchildVersion: buildinfo.Version, Apps: apps, CertGlobs: certs,
		Previous: host_check.Latest(reportDir), Caddyfile: caddy})
	b, err := host_check.Marshal(r)
	if err != nil {
		fmt.Fprintln(os.Stderr, prog+":", err)
		return exitCheckInvalid
	}
	if *asJSON {
		_, _ = os.Stdout.Write(append(b, '\n'))
	} else {
		p, err := host_check.WriteReport(reportDir, r, b, keepN)
		if err != nil {
			fmt.Fprintln(os.Stderr, prog+":", err)
			return exitCheckError
		}
		c := host_check.Count(r)
		fmt.Fprintf(os.Stderr, prog+": %s (critical %d, high %d, medium %d, low %d, not readable %d)\n", p, c.Critical, c.High, c.Medium, c.Low, c.Unreadable)
	}
	if *failOn != "" {
		if m := host_check.MaxSeverity(r); m != "" && host_check.SeverityRank(m) >= host_check.SeverityRank(*failOn) {
			return exitCheckFailOn
		}
	}
	return exitCheckOK
}

// Agent runs one agent subcommand of `schild-agent`: enrol, init, run,
// once or status. log is used by run and once.
func Agent(sub string, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("schild-agent "+sub, flag.ExitOnError)
	dir := fs.String("dir", host_agent.DefaultDir, "agent directory: key (0600) and agent.json, outside any source checkout")
	switch sub {
	case "enrol", "enroll":
		gw := fs.String("gateway", "", "agent URL of the gateway, https://<gateway>:8790 (from the dashboard)")
		name := fs.String("gateway-name", "", "the gateway's node_name (from the dashboard)")
		pin := fs.String("pin", "", "sha256:<hex> of the gateway's agent certificate (from the dashboard)")
		code := fs.String("code", "", "one-time code XXXX-XXXX-XXXX-XXXX (from the dashboard)")
		keyid := fs.String("keyid", "", "key id (default <hostname>/agent/<yyyy-mm>)")
		hostname := fs.String("hostname", "", "host name (default: the system host name)")
		_ = fs.Parse(args)
		if *gw == "" || *pin == "" || *code == "" || *name == "" {
			return errors.New("enrol: --gateway, --gateway-name, --pin and --code are required (copy the line from the dashboard)")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		_, err := host_agent.Enrol(ctx, host_agent.EnrolOptions{Dir: *dir, GatewayURL: *gw, GatewayName: *name, Pin: *pin, Code: *code, KeyID: *keyid,
			Hostname: *hostname, Out: os.Stdout})
		return err
	case "init":
		gw := fs.String("gateway", "", "agent URL of the gateway, https://<gateway>:8790")
		name := fs.String("gateway-name", "", "the gateway's node_name")
		pin := fs.String("pin", "", "sha256:<hex> of the gateway's agent certificate")
		keyFile := fs.String("key", "", "existing key file to use (default: create <dir>/agent.key)")
		keyid := fs.String("keyid", "", "key id (default <hostname>/agent/<yyyy-mm>; required with --key)")
		hostname := fs.String("hostname", "", "host name (default: the system host name)")
		_ = fs.Parse(args)
		if *gw == "" || *pin == "" || *name == "" {
			return errors.New("init: --gateway, --gateway-name and --pin are required")
		}
		_, err := host_agent.Init(host_agent.InitOptions{Dir: *dir, GatewayURL: *gw, GatewayName: *name, Pin: *pin, KeyFile: *keyFile, KeyID: *keyid,
			Hostname: *hostname, Out: os.Stdout})
		return err
	case "run", "once":
		var apps multiFlag
		fs.Var(&apps, "app", "application path to inventory (repeatable; overrides agent.json apps)")
		interval := fs.Duration("interval", 0, "check interval (default agent.json interval_minutes or 24h; keep it equal to server_check.agents.interval on the gateway)")
		_ = fs.Parse(args)
		a, err := host_agent.New(*dir, log)
		if err != nil {
			return err
		}
		a.Version = buildinfo.Version
		if len(apps) > 0 {
			a.Apps = apps
		}
		if *interval > 0 {
			if *interval < 5*time.Minute {
				return errors.New("--interval at least 5m")
			}
			a.Interval = *interval
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if sub == "once" {
			return a.RunOnce(ctx, time.Now().Add(10*time.Minute))
		}
		log.Info("schild-agent running: checks read only, reports go only to the gateway, no commands accepted",
			"gateway", a.State.GatewayURL, "keyid", a.State.KeyID, "interval", a.Interval.String())
		return a.Run(ctx)
	case "status":
		_ = fs.Parse(args)
		st, err := host_agent.LoadState(*dir)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "gateway:     %s (%s)\npin:         %s\nkey id:      %s\nkey file:    %s\nfingerprint: %s\nenrolled:    %s\n",
			st.GatewayURL, st.GatewayName, st.Pin, st.KeyID, st.KeyFile, st.Fingerprint, st.EnrolledAt)
		return nil
	}
	return fmt.Errorf("unknown command %q (schild-agent help)", sub)
}

// AgentUsage is the help text of schild-agent.
const AgentUsage = `schild-agent - Schild Agent: read-only server check on an app VM, signed reports to the Schild Gateway

Install schild-agent on internal VMs and schild on the reverse proxy. schild-agent contains
no proxy, no WAF, no dashboard and opens no listener.

Usage:
  schild-agent enrol --gateway https://GW:8790 --gateway-name NAME --pin sha256:HEX --code XXXX-XXXX-XXXX-XXXX [--dir /etc/schild-agent]
        create the agent key (0600) and enrol it with the one-time code from the dashboard;
        prints the key fingerprint to compare in the dashboard
  schild-agent init --gateway https://GW:8790 --gateway-name NAME --pin sha256:HEX [--key FILE --keyid ID] [--dir DIR]
        without a code: create (or use) the agent key and print the entry for agents.keys
        of the block server_check in the gateway's Caddyfile; contacts nobody
  schild-agent run  [--dir DIR] [--app PATH]... [--interval 24h]   check and deliver on an interval (systemd service)
  schild-agent once [--dir DIR] [--app PATH]...                    check and deliver once
  schild-agent status [--dir DIR]                                  show the enrolment
  schild-agent check [--dir DIR] [--keep N] [--json] [--app PATH]... [--cert GLOB]... [--fail-on SEVERITY] [--privileges]
        the same local check as schild check (same flags, same report, nothing delivered);
        exit 0 written, 1 error, 2 usage, 3 --fail-on hit, 4 report invalid
  schild-agent version                                             show the version

No listener, no commands: the gateway only answers with an ack.
Environment: SCHILD_LOG_LEVEL, SCHILD_LOG_FORMAT (json|text), SCHILD_CONFIG (check only).
`
