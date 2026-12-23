package main

import (
	"log/slog"
	"os"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/host/hostcli"
	"github.com/deutschland-schild/schild/gateway/internal/host/hostsetup"
	"github.com/deutschland-schild/schild/gateway/internal/lib/buildinfo"
)

// longDescription is the head of `schild help`.
const longDescription = `Schild Gateway: a proxy with WAF, events and dashboard, built on Caddy.

run, reload, validate and adapt are commands of Caddy. ` + "`schild help COMMAND`" + ` explains one command.

Without --config every command reads $SCHILD_CONFIG, else /etc/schild/schild.yaml.

Changes to schild.yaml and the Caddyfile take effect with "schild reload"; a setting only a start reads
is refused by name and needs a restart. SIGHUP and "schild rules sync local" only load rules.d again.
Settings changed in the dashboard apply at once, are stored in the data directory and win over schild.yaml.

Environment: SCHILD_CONFIG, SCHILD_DATA_DIR, SCHILD_LOG_LEVEL, SCHILD_LOG_FORMAT (json|text),
SCHILD_CADDY_LOG_LEVEL, SCHILD_GEO_TOKEN (token of geo.provider instead of geo.token_file),
SCHILD_HOST_CHECK_TRIGGER (request file of the server check for a schild in a container),
SCHILD_HOST_CHECK_INPROCESS=1 (the dashboard runs the server check itself; schild runs on the host).
Test lab only, ignored by release builds: SCHILD_ALLOW_TEST_KEYS=1 (start despite test keys or the test CA),
SCHILD_WAF_MAX_EVALS and SCHILD_WAF_QUEUE_WAIT_MS (override waf.max_concurrent_evals and waf.queue_wait_ms),
SCHILD_HOST_AGENTS=1, SCHILD_EVENTS_NDJSON_DIR, SCHILD_CROWDSEC_HUB_URL.`

// hostCommands are the commands schild adds to those of Caddy.
var hostCommands = []command_line.Command{
	{Name: "init", Short: "Writes a starter schild.yaml", Long: `  schild init --caddyfile FILE [--caddy-storage DIR] [--config FILE] [--node-name NAME] [--force]
      take the place of a Caddy: write a starter schild.yaml that loads
      your Caddyfile, list the sites that still need
      "import schild" and the commands that copy Caddy's certificates;
      the Caddyfile itself is never changed (schild init -h)
  schild init [--upstream URL] [--config FILE] [--node-name NAME] [--force]
      behind another web server: write a starter schild.yaml for a proxy
      in front of one application; both forms check the
      file like schild preflight and keep an existing one unless --force`, Run: cmdInit},
	{Name: "preflight", Short: "Checks what schild run checks before it starts", Long: `  schild preflight [--config FILE]
      refuse test agent keys, "test" key ids and the test lab CA;
      checks the Caddyfile in ingress mode; prints the result,
      exit 1 when schild would refuse to start`, Run: cmdPreflight},
	{Name: "ingress", Short: "Checks the Caddyfile of schild", Long: `  schild ingress validate [--config FILE] [--adapt-only]
      check schild.yaml and the Caddyfile of ingress.caddyfile without
      starting: stock Caddyfile adapter, schild directive on every site
      that reaches a backend; then, as the current user: data directory,
      certificate storage, Caddy provisioning, log files and sockets of
      the Caddyfile (--adapt-only: the Caddyfile only); exit 1 on REFUSE`, Run: cmdIngress},
	{Name: "allow", Short: "Shows and changes the local allowlist", Long: `  schild allow IP|CIDR|HOST [--ttl 24h|7d|30d|never] [--label TEXT] [--level no_block|bypass_waf]
  schild allow --mine [--ttl ...] [--label TEXT] allow the address of the current SSH session (SSH_CONNECTION)
  schild allow list | rm ID
      show or remove local allowlist entries`, Run: cmdAllow},
	{Name: "token", Short: "Manages the tokens of the agent API", Long: `  schild token add [--scope SCOPE] [--expires 90d] [--label TEXT] | list | revoke ID | log [ID]
      agent API tokens (agent_api in schild.yaml); shown once, stored hashed;
      SCOPE: ` + contractapi.ScopeList() + `; write scopes need --label`, Run: cmdToken},
	{Name: "portal", Short: "Manages the portal keys of the integration API", Long: `  schild portal add (--website ID ... | --all-websites) --allow CAPABILITY ... --label TEXT [--expires 365d]
                  | list | revoke ID | website ID --website ID (--allow CAPABILITY ... | --default) | prune
      portal keys of the integration API (integration_api in schild.yaml):
      the backend of a hoster's portal opens sessions for single websites;
      shown once, stored hashed`, Run: cmdPortal},
	{Name: "status", Short: "Shows profile, backend, allowlist and health", Long: `  schild status [--config FILE]
      show profile, backend, allowlist and health; says when settings
      saved in the dashboard no longer fit schild.yaml`, Run: cmdStatus},
	{Name: "dashboard", Short: "Shows the setup code or resets the dashboard access", Long: `  schild dashboard setup-code [--config FILE] [--data DIR]
      host only: print the one-time setup code of the first start again
      (needs a running schild without a dashboard password)
  schild dashboard reset-password [--config FILE] [--data DIR]
      host only: remove all dashboard users and sessions, print a new
      one-time setup code once; through the running gateway's control
      path, or directly while schild is stopped; events, settings and
      blocks stay; exit 0 done, 1 error or refused, 2 usage`, Run: cmdDashboard},
	{Name: "rules", Short: "Loads the rules of a repository again", Long: `  schild rules sync local|crowdsec [--config FILE] [--data DIR]
      host only: local loads rules.d again without a restart (SIGHUP does
      the same), crowdsec checks the hub now; a set that does not build
      leaves the running rules in place
  schild rules reset crowdsec [--config FILE] [--data DIR]
      host only: back to the crowdsec rules of the image, through the
      running gateway's control path or directly while schild is stopped`, Run: cmdRules},
	{Name: "lock", Short: "Sets, ends and lists access locks of websites", Long: `  schild lock on WEBSITE [--path PATH]... [--except PATH]... [--address IP|CIDR]... [--own-networks]
                  [--password-stdin] [--message TEXT]
      host only: access lock of a website, whole website or paths
  schild lock off WEBSITE | status
      off at once, or list the locks in force (schild lock -h)`, Run: cmdLock},
	{Name: "front", Short: "Runs a front proxy that fails open", Long: `  schild front --listen ADDR --schild URL --app URL [--timeout 30s] [--access-dir /var/lib/schild] [--no-access-lock]
      front proxy: fail-open only on connection refused, 503 on timeout;
      never fail-open while an access lock is in force or the front cannot
      read schild's lock file below --access-dir (mount the storage read-only)`, Run: cmdFront},
	{Name: "geo-fixture", Short: "Writes a geo database for tests (TEST ONLY)", Long: `  schild geo-fixture --out FILE
      TEST ONLY geo database of documentation ranges`, Run: cmdGeoFixture},
	{Name: "health", Short: "Answers whether schild is ready (container health check)", Long: `  schild health [--url http://127.0.0.1:9101/readyz]
      exit 0 when ready (container health check)`, Run: cmdHealth},
	{Name: "logcheck", Short: "Checks access logs against the hard limits", Long: `  schild logcheck [-format auto|combined|combined-rl|nginx-json|apache-check|caddy] [--json] [SITE=]FILE ...
      access logs vs. the hard limits, per site; no IPs unless --show-ips`, Run: cmdLogcheck},
	{Name: "check", Short: "Checks the server schild runs on, read-only", Long: `  schild check [--config FILE] [--dir DIR] [--keep N] [--json] [--app PATH]... [--cert GLOB]... [--caddyfile FILE]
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
      remove those units again; reports and binary stay`, Run: cmdCheck},
	{Name: "firewall", Short: "Keeps the address blocks in nftables", Long: `  schild firewall run | status | off
      CAP_NET_ADMIN on the host's network: keep schild's address blocks
      in the nftables table "inet schild" (ports 80 and 443, kernel
      timeouts), from the agent API (schild firewall -h)`, Run: cmdFirewall},
	{Name: "cluster", Short: "Manages a group of gateways", Long: `  schild cluster secret | status | remove NODE | drain
      a group of gateways that share their address blocks from node to
      node, no store beside them; set up by cluster.secret_file and
      cluster.peers in schild.yaml (schild cluster -h)`, Run: cmdCluster},
	{Name: "audit", Short: "Shows the audit log", Long: `  schild audit [--website ID] [--token ID] [--action A] [--since 7d] [--json]
      host only: the audit log, newest first: who changed what, when,
      through which way, and what it was before; reads only, also next
      to a running schild (schild audit -h)
  schild audit check
      name the numbers missing between kept entries (an entry removed
      by hand); exit 1 when there is a hole`, Run: cmdAudit},
}

func init() {
	for _, c := range hostCommands {
		command_line.Register(c)
	}
}

// cmdCheck is the server check. install and uninstall set up its systemd
// units; the check itself stays read only (FEAT-16).
func cmdCheck(args []string) error {
	if len(args) > 0 && (args[0] == "install" || args[0] == "uninstall") {
		os.Exit(hostsetup.Main(args[0], args[1:], buildinfo.Version))
	}
	os.Exit(hostcli.Check("schild check", args))
	return nil
}

func logger() *slog.Logger { return hostcli.Logger("schild") }
