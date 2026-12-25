package impl

import (
	"slices"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/embedded_caddy"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/caddymodule" // the directive schild
)

const wantRollWarning = "log_roll_disabled: output file /var/log/caddy/access.log uses roll_disabled; the embedded Caddy does not reopen it, so the logrotate rule needs copytruncate (schild check: logs.logrotate_config)"

// TestLogRollDisabled (ADR-0011 section 6): every `output file <path>` with
// roll_disabled is one log_roll_disabled warning (once per path), files
// that Caddy rolls itself and other outputs are not. A reload does not repeat them.
func TestLogRollDisabled(t *testing.T) {
	dir := t.TempDir()
	p := embedded_caddy.WriteFile(t, dir, "Caddyfile", `{
	log {
		output file /var/log/caddy/global.log {
			roll_disabled
		}
	}
}
(access_log) {
	log {
		output file /var/log/caddy/access.log {
			roll_disabled
		}
		format json
	}
}
http://a.example.test {
	schild
	import access_log
	reverse_proxy 127.0.0.1:9
}
http://b.example.test {
	schild
	import access_log
	reverse_proxy 127.0.0.1:9
}
http://c.example.test {
	schild
	log {
		output file /var/log/caddy/rolled.log
	}
	reverse_proxy 127.0.0.1:9
}
http://d.example.test {
	schild
	log {
		output stderr
	}
	reverse_proxy 127.0.0.1:9
}
`)
	cfg, _, err := caddy_config.ReadCaddyfile(p)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{wantRollWarning, strings.Replace(wantRollWarning, "access.log", "global.log", 1)}
	if got := CheckCaddyConfig(cfg, nil); !slices.Equal(got, want) {
		t.Errorf("warnings %q, want %q", got, want)
	}
	if got := CheckCaddyConfig(cfg, cfg); len(got) != 0 {
		t.Errorf("warnings next to a running config: %q", got)
	}
}
