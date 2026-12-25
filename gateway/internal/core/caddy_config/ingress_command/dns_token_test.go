package ingress_command

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/caddy-dns/hetzner/v2"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_commands"
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/certificates/caddymodule"
)

// A DNS provider without a token passes Caddy's provisioning; `schild ingress
// validate` warns and says what it means.
func TestIngressValidateDNSToken(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root gets another result line")
	}
	old := readUnitSandbox
	defer func() { readUnitSandbox = old }()
	readUnitSandbox = func() unitSandbox { return unitSandbox{Known: true, Strict: true} }
	token := filepath.Join(t.TempDir(), "hetzner.token")
	cfg := test_commands.WriteStandalone(t, "*.example.test {\n\ttls {\n\t\tdns hetzner {file."+token+"}\n\t}\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n")
	run := func(args ...string) (string, error) {
		var err error
		out := test_commands.CaptureStdout(t, func() { err = runIngress(append([]string{"validate", "-config", cfg}, args...)) })
		return out, err
	}
	for _, args := range [][]string{nil, {"-adapt-only"}} {
		out, err := run(args...)
		if err != nil || !strings.Contains(out, "  warning   dns hetzner: the API token from {file."+token+"} is empty") || !strings.Contains(out, "obtains or renews none that needs this token\n") {
			t.Fatalf("%v, token file missing: %v\n%s", args, err, out)
		}
	}
	if err := os.WriteFile(token, []byte("TEST-ONLY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(); err != nil || !strings.HasSuffix(out, "result: PASS\n") {
		t.Fatalf("token there: %v\n%s", err, out)
	}
}
