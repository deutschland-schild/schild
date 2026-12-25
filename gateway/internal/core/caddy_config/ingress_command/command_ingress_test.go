package ingress_command

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/ingress"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_commands"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	hot_path "github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/caddymodule"
)

func TestIngressValidate(t *testing.T) {
	good := test_commands.WriteStandalone(t, "(schild) {\n\tschild\n}\nhttp://shop.example.de:18080 {\n\timport schild\n\treverse_proxy 127.0.0.1:9\n}\n")
	if err := runIngress([]string{"validate", "-config", good}); err != nil {
		t.Fatal(err)
	}
	if err := runIngress([]string{"validate", "-config", good, "-adapt-only"}); err != nil {
		t.Fatal(err)
	}
	bad := test_commands.WriteStandalone(t, "http://shop.example.de:18080 {\n\treverse_proxy 127.0.0.1:9\n}\n")
	if err := runIngress([]string{"validate", "-config", bad}); err == nil || !strings.Contains(err.Error(), "without schild") {
		t.Fatalf("unprotected site: %v", err)
	}
	// ADR-0014 amendment: a rewrite before schild is refused with the contract
	// message, one REFUSE line per finding.
	hidden := test_commands.WriteStandalone(t, "http://shop.example.de:18080 {\n\troute {\n\t\trewrite * /hidden?\n\t\tschild\n\t\treverse_proxy 127.0.0.1:9\n\t}\n}\n")
	var err error
	out := test_commands.CaptureStdout(t, func() { err = runIngress([]string{"validate", "-config", hidden, "-adapt-only"}) })
	if err == nil || !strings.Contains(err.Error(), ingress.CodeRewriteBeforeSchild) {
		t.Fatalf("rewrite before schild: %v\n%s", err, out)
	}
	want := ingress.Message(ingress.Finding{Server: "srv0", Route: "/routes/0", Hosts: []string{"shop.example.de"}, Directive: ingress.DirectiveRewrite,
		Rewrite: "/routes/0/handle/0/routes/0/handle/0/routes/0/handle/0", Schild: "/routes/0/handle/0/routes/0/handle/0/routes/1/handle/0"})
	if !strings.Contains(out, "  REFUSE    "+want+"\n") || !strings.Contains(out, "result: REFUSE (Caddyfile)") {
		t.Fatalf("missing %q in:\n%s", want, out)
	}
	loaded := map[string]modules.SchildServiceFactory{"schild.hot_path": new(hot_path.HotPathServiceFactory)}
	if caddy_config.CheckCaddyfileBeforeStart(io.Discard, hidden, t.TempDir(), loaded) == nil {
		t.Fatal("preflight accepted a rewrite before schild")
	}
	broken := test_commands.WriteStandalone(t, "http://shop.example.de:18080 {\n\tschild\n\treverse_proxy\n")
	if err := runIngress([]string{"validate", "-config", broken}); err == nil {
		t.Fatal("broken Caddyfile accepted")
	}
	// Preflight: production without keys passes, the Caddyfile is checked.
	if err := caddy_config.CheckCaddyfileBeforeStart(os.Stdout, good, t.TempDir(), loaded); err != nil {
		t.Fatal(err)
	}
	if err := caddy_config.CheckCaddyfileBeforeStart(io.Discard, bad, t.TempDir(), loaded); err == nil {
		t.Fatal("preflight accepted an unprotected site")
	}
}

// TestDeployExample keeps deploy/Caddyfile.ingress valid (adapt and directive check).
func TestDeployExample(t *testing.T) {
	const example = "../../../../deploy/Caddyfile.ingress"
	if _, err := caddy_config.LoadSettings(example); err != nil {
		t.Fatal(err)
	}
	ing, err := caddy_config.CheckCaddyfile(example, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// The only warning: the access log uses roll_disabled, so the host's
	// logrotate rule needs copytruncate (ADR-0011 section 6).
	if len(ing.Check.Warnings) != 1 || !strings.HasPrefix(ing.Check.Warnings[0], "log_roll_disabled: output file /var/log/caddy/access.log ") || len(ing.Check.Sites) != 3 {
		t.Fatalf("deploy example: %+v", ing.Check)
	}
}

// TestTestlabCaddyfiles keeps the Caddyfiles of the test lab valid. Its own module cannot
// import the gateway.
func TestTestlabCaddyfiles(t *testing.T) {
	t.Setenv("SCHILD_HOST_AGENTS", "1") // config/t1/api-agents
	files, err := filepath.Glob("../../../../../tests/testlab/compose/config/*/*/Caddyfile")
	if err != nil || len(files) == 0 {
		t.Fatalf("no Caddyfiles of the test lab: %v", err)
	}
	for _, file := range files {
		if _, err := caddy_config.LoadSettings(file); err != nil {
			t.Errorf("%s: %v", file, err)
		}
		if _, err := caddy_config.CheckCaddyfile(file, t.TempDir(), nil); err != nil {
			t.Errorf("%s: %v", file, err)
		}
	}
}

// TestIngressValidateLogRollDisabled (ADR-0011 section 6): roll_disabled is a
// warning with the contract message and a copytruncate logrotate rule,
// never an error (the result and the exit code stay PASS).
func TestIngressValidateLogRollDisabled(t *testing.T) {
	cfg := test_commands.WriteStandalone(t, "http://shop.example.de:18080 {\n\tschild\n\tlog {\n\t\toutput file /var/log/caddy/access.log {\n\t\t\troll_disabled\n\t\t}\n\t}\n\treverse_proxy 127.0.0.1:9\n}\n")
	var err error
	out := test_commands.CaptureStdout(t, func() { err = runIngress([]string{"validate", "-config", cfg, "-adapt-only"}) })
	if err != nil {
		t.Fatalf("roll_disabled is an error: %v\n%s", err, out)
	}
	for _, want := range []string{
		"  warning   log_roll_disabled: output file /var/log/caddy/access.log uses roll_disabled; the embedded Caddy does not reopen it, so the logrotate rule needs copytruncate (schild check: logs.logrotate_config)\n",
		"  suggest   logrotate rule for /var/log/caddy/access.log (file /etc/logrotate.d/schild-caddy-access):\n",
		"            /var/log/caddy/access.log {\n",
		"              copytruncate\n",
		"result: PASS (Caddyfile)\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}

// TestIngressValidateNoSideEffects: `schild ingress validate` with Caddy
// provisioning creates no log file, no log directory, no storage root and
// no data directory.
func TestIngressValidateNoSideEffects(t *testing.T) {
	logs := t.TempDir()
	cfg := test_commands.WriteStandalone(t, "http://shop.example.de:18080 {\n\tschild\n\tlog {\n\t\toutput file "+filepath.Join(logs, "sub", "access.log")+"\n\t}\n\treverse_proxy 127.0.0.1:9\n}\n")
	var err error
	out := test_commands.CaptureStdout(t, func() { err = runIngress([]string{"validate", "-config", cfg}) })
	if err != nil || !strings.Contains(out, "caddy provisioning: valid") {
		t.Fatalf("validate: %v\n%s", err, out)
	}
	if e, _ := os.ReadDir(logs); len(e) > 0 {
		t.Fatalf("validation created %s", e[0].Name())
	}
	for _, n := range []string{"caddy", "data"} {
		if _, err := os.Stat(filepath.Join(filepath.Dir(cfg), n)); err == nil {
			t.Fatalf("validation created %s", n)
		}
	}
}
