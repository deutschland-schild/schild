// Command schild is the Schild Gateway: a reverse proxy with WAF (Caddy,
// Coraza, OWASP CRS, CrowdSec Hub rules) and local events, with its
// dashboard and the server check of its own host (`schild check`).
// schild-agent (cmd/schild-agent) for app servers behind it is not part of
// the first version.
//
//	schild init     [-config FILE] [-caddyfile FILE | -upstream URL] [-node-name NAME] [-force]   (starter schild.yaml)
//	schild run      [-config /etc/schild/schild.yaml] [-check]
//	schild preflight [-config ...]   (ADR-0012 test key check, prints and exits)
//	schild ingress validate [-config ...] [-adapt-only]   (ADR-0014 Caddyfile check)
//	schild allow    <ip|cidr|host> [-ttl 7d] [-label "..."] [-level no_block|bypass_waf]
//	schild allow    --mine [-ttl 7d]   (address of the current SSH session)
//	schild allow    list | rm <id>
//	schild token    add|list|revoke|log   (agent API tokens, FEAT-11)
//	schild portal   add|list|revoke|website|prune   (portal keys of the integration API, ADR-0009)
//	schild status   [-config ...]
//	schild dashboard setup-code | reset-password [-config ...] [-data DIR]   (host only, FEAT-12 addendum)
//	schild rules    sync local|crowdsec | reset crowdsec [-config ...] [-data DIR]   (host only)
//	schild lock     on|off|status WEBSITE ...   (host only, FEAT-09)
//	schild audit    [--website ID] [--token ID] [--action A] [--since 7d] [--json] | check   (audit log, FEAT-16)
//	schild version
//	schild front    -listen :80 -schild http://127.0.0.1:8080 -app http://127.0.0.1:8081
//	schild geo-fixture -out geo.mmdb   (TEST ONLY database of documentation ranges)
//	schild health | logcheck ...   (container health check, FEAT-03 log check)
//	schild check    [-dir DIR] ...   (read-only server check of this host, FEAT-16)
//	schild check install | uninstall   (FEAT-16: the check's systemd units, from this binary)
//
// `schild help` prints the full usage with flags and exit codes. Multipath
// TCP stays off for every listener (multipath_test.go).
//
//go:debug multipathtcp=0
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/app"
	"github.com/deutschland-schild/schild/gateway/internal/buildinfo"
	"github.com/deutschland-schild/schild/gateway/internal/control"
	"github.com/deutschland-schild/schild/gateway/internal/host/hostcli"
	"github.com/deutschland-schild/schild/gateway/internal/host/hostsetup"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/caddymod"
)

func usage() {
	fmt.Fprint(os.Stderr, `schild - Schild Gateway (proxy with WAF, events, dashboard)

Usage:
  schild init     -caddyfile FILE [-caddy-storage DIR] [-config FILE] [-node-name NAME] [-force]
                                                 take the place of a Caddy: write a starter schild.yaml that loads
                                                 your Caddyfile, list the sites that still need
                                                 "import schild" and the commands that copy Caddy's certificates;
                                                 the Caddyfile itself is never changed (schild init -h)
  schild init [--upstream URL] [--config FILE] [--node-name NAME] [--force]
                                                 behind another web server: write a starter schild.yaml for a proxy
                                                 in front of one application; both forms check the
                                                 file like schild preflight and keep an existing one unless -force
  schild run      [-config FILE] [-data DIR] [-check]
                                                 run the proxy, dashboard and metrics (-check: preflight only);
                                                 upgrades schild.db of an older release at start and keeps a
                                                 backup copy next to it (schild.db.backup-vN)
  schild preflight [-config FILE]                refuse test agent keys, "test" key ids and the test lab CA;
                                                 checks the Caddyfile in ingress mode; prints the result,
                                                 exit 1 when schild would refuse to start
  schild ingress validate [-config FILE] [-adapt-only]
                                                 check schild.yaml and the Caddyfile of ingress.caddyfile without
                                                 starting: stock Caddyfile adapter, schild directive on every site
                                                 that reaches a backend; then, as the current user: data directory,
                                                 certificate storage, Caddy provisioning, log files and sockets of
      the Caddyfile (--adapt-only: the Caddyfile only); exit 1 on REFUSE
  schild ingress reload [--config FILE] [--data DIR] [--force] [--file] [--check] [--json]
                                                 host only: load the Caddyfile again without a restart; what schild
                                                 refuses leaves the running Caddyfile in place, exit 1
  schild ingress load [--config FILE] [--data DIR] [--force] [--check] [--json] FILE|-
                                                 host only: send a whole Caddyfile (- for standard input); schild
                                                 checks it, loads it without a restart and keeps it in its
      data directory, where a start reads it (reload --file goes
                                                 back to ingress.caddyfile); a refused one changes nothing,
      exit 1; --check: the checks only; --json: one JSON object
                                                 with a code for programs
  schild allow    IP|CIDR|HOST [-ttl 24h|7d|30d|never] [-label TEXT] [-level no_block|bypass_waf]
  schild allow    --mine [-ttl ...] [-label TEXT] allow the address of the current SSH session (SSH_CONNECTION)
  schild allow    list | rm ID                   show or remove local allowlist entries
  schild token    add [--scope SCOPE] [--expires 90d] [--label TEXT] | list | revoke ID | log [ID]
                                                 agent API tokens (agent_api in schild.yaml); shown once, stored hashed;
                                                 SCOPE: `+contractapi.ScopeList()+`; write scopes need --label
  schild portal   add (--website ID ... | --all-websites) --allow CAPABILITY ... --label TEXT [--expires 365d]
                  | list | revoke ID | website ID --website ID (--allow CAPABILITY ... | --default) | prune
                                                 portal keys of the integration API (integration_api in schild.yaml):
                                                 the backend of a hoster's portal opens sessions for single websites;
                                                 shown once, stored hashed
  schild status   [-config FILE]                 show profile, backend, allowlist and health; says when settings
                                                 saved in the dashboard no longer fit schild.yaml
  schild dashboard setup-code [-config FILE] [-data DIR]
                                                 host only: print the one-time setup code of the first start again
                                                 (needs a running schild without a dashboard password)
  schild dashboard reset-password [--config FILE] [--data DIR]
                                                 host only: remove all dashboard users and sessions, print a new
                                                 one-time setup code once; through the running gateway's control
                                                 path, or directly while schild is stopped; events, settings and
                                                 blocks stay; exit 0 done, 1 error or refused, 2 usage
  schild rules    sync local|crowdsec [-config FILE] [-data DIR]
                                                 host only: local loads rules.d again without a restart (SIGHUP does
                                                 the same), crowdsec checks the hub now; a set that does not build
                                                 leaves the running rules in place
  schild rules reset crowdsec [--config FILE] [--data DIR]
                                                 host only: back to the crowdsec rules of the image, through the
                                                 running gateway's control path or directly while schild is stopped
  schild lock     on WEBSITE [-path PATH]... [-except PATH]... [-address IP|CIDR]... [-own-networks]
                  [--password-stdin] [--message TEXT]
                                                 host only: access lock of a website, whole website or paths
  schild lock     off WEBSITE | status           off at once, or list the locks in force (schild lock -h)
  schild version                                show the version and the embedded Caddy version
  schild front    -listen ADDR -schild URL -app URL [-timeout 30s] [-access-dir /var/lib/schild] [-no-access-lock]
                                                 front proxy: fail-open only on connection refused, 503 on timeout;
                                                 never fail-open while an access lock is in force or the front cannot
                                                 read schild's lock file below -access-dir (mount the storage read-only)
  schild geo-fixture -out FILE                   TEST ONLY geo database of documentation ranges
  schild health   [-url http://127.0.0.1:9101/readyz]   exit 0 when ready (container health check)
  schild logcheck [-format auto|combined|combined-rl|nginx-json|apache-check|caddy] [-json] [SITE=]FILE ...
                                                 access logs vs. the hard limits, per site; no IPs unless -show-ips
  schild check    [-config FILE] [-dir DIR] [-keep N] [-json] [-app PATH]... [-cert GLOB]... [-caddyfile FILE]
                  [--hostname NAME] [--trigger-file FILE] [--fail-on SEVERITY] [--privileges]
                                                 read-only server check of this host, writes a host report (0640);
      exit 0 written, 1 error, 2 usage, 3 --fail-on hit, 4 report invalid
                                                 (schild check -h)
  schild check install [--mode auto|container|service] [--gid N] [--app PATH]... [--cert GLOB]... [--caddyfile FILE]
                       [--no-start] [--dry-run]
                                                 as root on the host: set up the daily check and "Jetzt prüfen" as
                                                 systemd units from this binary and run the first check; a binary
                                                 copied out of the image is put at /usr/local/bin/schild
  schild check uninstall                         remove those units again; reports and binary stay
  schild firewall run | status | off            CAP_NET_ADMIN on the host's network: keep schild's address blocks
                                                 in the nftables table "inet schild" (ports 80 and 443, kernel
                                                 timeouts), from the agent API (schild firewall -h)
  schild cluster  secret | status | remove NODE | drain
                                                 a group of gateways that share their address blocks from node to
                                                 node, no store beside them; set up by cluster.secret_file and
                                                 cluster.peers in schild.yaml (schild cluster -h)
  schild audit    [--website ID] [--token ID] [--action A] [--since 7d] [--json]
                                                 host only: the audit log, newest first: who changed what, when,
                                                 through which way, and what it was before; reads only, also next
                                                 to a running schild (schild audit -h)
  schild audit check                             name the numbers missing between kept entries (an entry removed
                                                 by hand); exit 1 when there is a hole

Changes to schild.yaml take effect after a restart of schild (systemctl restart schild, docker compose
restart), changes to the Caddyfile after "schild ingress reload". SIGHUP and "schild rules sync local" only load rules.d again. Settings changed in the dashboard
apply at once, are stored in the data directory and win over schild.yaml.

Environment: SCHILD_CONFIG, SCHILD_DATA_DIR, SCHILD_LOG_LEVEL, SCHILD_LOG_FORMAT (json|text),
SCHILD_CADDY_LOG_LEVEL, SCHILD_GEO_TOKEN (token of geo.provider instead of geo.token_file),
SCHILD_HOST_CHECK_TRIGGER (request file of the server check for a schild in a container),
SCHILD_HOST_CHECK_INPROCESS=1 (the dashboard runs the server check itself; schild runs on the host).
Test lab only, ignored by release builds: SCHILD_ALLOW_TEST_KEYS=1 (start despite test keys or the test CA),
SCHILD_WAF_MAX_EVALS and SCHILD_WAF_QUEUE_WAIT_MS (override waf.max_concurrent_evals and waf.queue_wait_ms),
SCHILD_HOST_AGENTS=1, SCHILD_EVENTS_NDJSON_DIR, SCHILD_CROWDSEC_HUB_URL.
`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit(os.Args[2:])
	case "run":
		err = cmdRun(os.Args[2:])
	case "preflight":
		err = cmdRun(append([]string{"-check"}, os.Args[2:]...))
	case "allow":
		err = cmdAllow(os.Args[2:])
	case "token":
		err = cmdToken(os.Args[2:])
	case "portal":
		err = cmdPortal(os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:])
	case "dashboard":
		err = cmdDashboard(os.Args[2:])
	case "rules":
		err = cmdRules(os.Args[2:])
	case "lock":
		err = cmdLock(os.Args[2:])
	case "ingress":
		err = cmdIngress(os.Args[2:])
	case "version", "-version", "--version":
		fmt.Println(buildinfo.String())
		fmt.Printf("  caddy %s (embedded)\n", caddymod.CaddyVersion())
		for k, v := range buildinfo.Deps() {
			fmt.Printf("  %s %s\n", k, v)
		}
	case "front":
		err = cmdFront(os.Args[2:])
	case "geo-fixture":
		err = cmdGeoFixture(os.Args[2:])
	case "health":
		err = cmdHealth(os.Args[2:])
	case "logcheck":
		err = cmdLogcheck(os.Args[2:])
	case "check":
		// FEAT-16: install and uninstall set up the check's systemd units; the
		// check itself stays read only.
		if len(os.Args) > 2 && (os.Args[2] == "install" || os.Args[2] == "uninstall") {
			os.Exit(hostsetup.Main(os.Args[2], os.Args[3:], buildinfo.Version))
		}
		os.Exit(hostcli.Check("schild check", os.Args[2:]))
	case "firewall":
		err = cmdFirewall(os.Args[2:])
	case "cluster":
		err = cmdCluster(os.Args[2:])
	case "audit":
		err = cmdAudit(os.Args[2:])
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		// A command that already printed its findings and result (schild
		// ingress validate) is not repeated on stderr: two streams would
		// mix the report.
		if !errors.As(err, new(reportedError)) {
			fmt.Fprintln(os.Stderr, "schild:", err)
		}
		os.Exit(1)
	}
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", "", "schild.yaml (default $SCHILD_CONFIG or /etc/schild/schild.yaml)")
	data := fs.String("data", "", "data directory (default $SCHILD_DATA_DIR or storage.path)")
	check := fs.Bool("check", false, "run the preflight only: print the result and exit")
	_ = fs.Parse(args)
	log := logger()
	cfg, base, err := app.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	// ADR-0012: before anything else, so `schild preflight` says it too.
	if err := app.CheckHostAgents(cfg, os.Getenv); err != nil {
		return err
	}
	pf := preflight.Site(cfg)
	if *check {
		printStoredSettings(app.DataDir(cfg, *data), base)
	}
	ingressErr := checkIngress(cfg, app.DataDir(cfg, *data), *check)
	budgetErr := checkBudget(cfg, app.DataDir(cfg, *data), *check)
	if *check {
		pf.Print(os.Stdout)
		if err := pf.Err(); err != nil {
			return err
		}
		if ingressErr != nil {
			return ingressErr
		}
		return budgetErr
	}
	if err := pf.Enforce(log); err != nil {
		return err
	}
	if ingressErr != nil {
		return ingressErr
	}
	if budgetErr != nil {
		return budgetErr
	}
	// One gateway per data directory; the lock also tells
	// `schild dashboard reset-password` that it must use the control path.
	dir := app.DataDir(cfg, *data)
	release, err := control.Lock(dir)
	if errors.Is(err, control.ErrLocked) {
		return fmt.Errorf("data directory %s is in use by another schild process (a running gateway or schild dashboard reset-password); not started", dir)
	}
	if err != nil {
		return fmt.Errorf("gateway lock %s: %w", control.LockPath(dir), err)
	}
	defer release()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// The first signal starts the graceful shutdown; from then on the default
	// handling is back, so a second Ctrl-C or SIGTERM ends a hung shutdown.
	go func() {
		<-ctx.Done()
		stop()
	}()
	// Without this a SIGHUP ends the process. It stays buffered during the start.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	a, err := app.New(ctx, app.Options{ConfigPath: *cfgPath, DataDir: *data, Log: log, BodyTemp: true})
	if err != nil {
		return err
	}
	go a.ReloadOnSignal(ctx, hup)
	if srv, err := a.ServeControl(ctx, dir); err != nil {
		log.Warn("control path not available: schild dashboard reset-password needs schild stopped", "path", control.SocketPath(dir), "err", err)
	} else {
		defer srv.Close()
	}
	return a.Run(ctx)
}
