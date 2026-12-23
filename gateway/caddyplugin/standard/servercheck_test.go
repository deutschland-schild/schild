//go:build !release

package standard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/start_checks"
)

// No way of loading a config gets around the rule that this version has no agents
// (ADR-0012): not Caddy, and `schild preflight` says it before.
func TestAgentsAreRefusedEverywhere(t *testing.T) {
	t.Setenv("SCHILD_HOST_AGENTS", "")
	for _, c := range []struct{ name, module, want string }{
		{"server check only", `{}`, ""},
		{"agents", `{"agents":{"enabled":true,"listen":"127.0.0.1:8790"}}`, "not part of this version"},
		{"agent keys", `{"agents":{"keys":[{"keyid":"a","public_key":"ed25519:` + strings.Repeat("A", 43) + `="}]}}`, "not part of this version"},
	} {
		t.Run(c.name, func(t *testing.T) {
			whole, app := adapted(t)
			app["modules"].(map[string]any)["servercheck"] = json.RawMessage(c.module)
			b, err := json.Marshal(whole)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "caddy.json")
			if err := os.WriteFile(path, b, 0o600); err != nil {
				t.Fatal(err)
			}
			var cfg caddy.Config
			if err := json.Unmarshal(b, &cfg); err != nil {
				t.Fatal(err)
			}
			for way, err := range map[string]error{
				"validate":  caddy.Validate(&cfg),
				"preflight": start_checks.PreflightCommand.Run([]string{"--config", path}),
			} {
				if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
					t.Errorf("%s: %v, want %q", way, err, c.want)
				}
			}
		})
	}
}
