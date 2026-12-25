package main

import (
	"log/slog"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config/ingress_command"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/proxy_command"
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/preflight/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/setup_wizard/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/status_command/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/host/failopen/front_command"
	"github.com/deutschland-schild/schild/gateway/internal/host/logcheck"
	"github.com/deutschland-schild/schild/gateway/internal/lib/process_log"
)

// longDescription is the head of `schild help`.
const longDescription = `Schild Gateway: a proxy with WAF, events and dashboard, built on Caddy.

run, reload, validate and adapt are commands of Caddy. ` + "`schild help COMMAND`" + ` explains one command.

Without --config every command reads $SCHILD_CONFIG, else /etc/schild/Caddyfile.

The settings of schild stand in the global option schild of the Caddyfile. Changes take effect with "schild reload"; a setting only a start reads
is refused by name and needs a restart. SIGHUP and "schild rules sync local" only load rules.d again.
What the Caddyfile leaves out can be set in the dashboard: that applies at once and is stored in the data directory.
What the Caddyfile sets is fixed, and the dashboard shows it as set there.

Environment: SCHILD_CONFIG, SCHILD_DATA_DIR (wins over data_dir),
SCHILD_LOG_LEVEL, SCHILD_LOG_FORMAT (json|text; "schild run" logs through the log options of the Caddyfile),
SCHILD_GEO_TOKEN (token of geo.provider instead of geo.token_file),
SCHILD_HOST_CHECK_TRIGGER (request file of the server check for a schild in a container),
SCHILD_HOST_CHECK_INPROCESS=1 (the dashboard runs the server check itself; schild runs on the host).
Test lab only, ignored by release builds: SCHILD_ALLOW_TEST_KEYS=1 (start despite test keys or the test CA),
SCHILD_WAF_MAX_EVALS and SCHILD_WAF_QUEUE_WAIT_MS (override waf.max_concurrent_evals and waf.queue_wait_ms),
SCHILD_HOST_AGENTS=1, SCHILD_EVENTS_NDJSON_DIR, SCHILD_CROWDSEC_HUB_URL.`

// hostCommands are the commands schild adds to those of Caddy.
var hostCommands = []command_line.Command{
	ingress_command.IngressCommand,
	proxy_command.ProxyCommand,
	front_command.FrontCommand,
	logcheck.LogcheckCommand,
}

func init() {
	for _, c := range hostCommands {
		command_line.Register(c)
	}
}

func logger() *slog.Logger { return process_log.Logger("schild") }
