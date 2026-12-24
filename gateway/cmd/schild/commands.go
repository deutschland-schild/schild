package main

import (
	"log/slog"

	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog/audit_command"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config/ingress_command"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/start_checks"
	"github.com/deutschland-schild/schild/gateway/internal/core/status_command"
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/setup_wizard/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/host/failopen/front_command"
	"github.com/deutschland-schild/schild/gateway/internal/host/logcheck"
	"github.com/deutschland-schild/schild/gateway/internal/lib/process_log"
)

// longDescription is the head of `schild help`.
const longDescription = `Schild Gateway: a proxy with WAF, events and dashboard, built on Caddy.

run, reload, validate and adapt are commands of Caddy. ` + "`schild help COMMAND`" + ` explains one command.

Without --config every command reads $SCHILD_CONFIG, else /etc/schild/schild.yaml.

Changes to schild.yaml and the Caddyfile take effect with "schild reload"; a setting only a start reads
is refused by name and needs a restart. SIGHUP and "schild rules sync local" only load rules.d again.
Settings changed in the dashboard apply at once, are stored in the data directory and win over the configuration.

Environment: SCHILD_CONFIG, SCHILD_DATA_DIR, SCHILD_LOG_LEVEL, SCHILD_LOG_FORMAT (json|text),
SCHILD_CADDY_LOG_LEVEL, SCHILD_GEO_TOKEN (token of geo.provider instead of geo.token_file),
SCHILD_HOST_CHECK_TRIGGER (request file of the server check for a schild in a container),
SCHILD_HOST_CHECK_INPROCESS=1 (the dashboard runs the server check itself; schild runs on the host).
Test lab only, ignored by release builds: SCHILD_ALLOW_TEST_KEYS=1 (start despite test keys or the test CA),
SCHILD_WAF_MAX_EVALS and SCHILD_WAF_QUEUE_WAIT_MS (override waf.max_concurrent_evals and waf.queue_wait_ms),
SCHILD_HOST_AGENTS=1, SCHILD_EVENTS_NDJSON_DIR, SCHILD_CROWDSEC_HUB_URL.`

// hostCommands are the commands schild adds to those of Caddy.
var hostCommands = []command_line.Command{
	start_checks.PreflightCommand,
	ingress_command.IngressCommand,
	status_command.StatusCommand,
	front_command.FrontCommand,
	status_command.HealthCommand,
	logcheck.LogcheckCommand,
	audit_command.AuditCommand,
}

func init() {
	for _, c := range hostCommands {
		command_line.Register(c)
	}
}

func logger() *slog.Logger { return process_log.Logger("schild") }
