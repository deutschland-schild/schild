//go:build !release

package standard

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

// Caddy refuses a config with agents, which this version does not have (ADR-0012).
func TestAgentsAreRefused(t *testing.T) {
	t.Setenv("SCHILD_HOST_AGENTS", "")
	for _, c := range []struct{ name, module, want string }{
		{"server check only", `{}`, ""},
		{"agents", `{"agents":{"enabled":true,"listen":"127.0.0.1:8790"}}`, "not part of this version"},
		{"agent keys", `{"agents":{"keys":[{"keyid":"a","public_key":"ed25519:` + strings.Repeat("A", 43) + `="}]}}`, "not part of this version"},
	} {
		t.Run(c.name, func(t *testing.T) {
			whole, app := adapted(t)
			app["modules"].(map[string]any)["server_check"] = json.RawMessage(c.module)
			b, err := json.Marshal(whole)
			if err != nil {
				t.Fatal(err)
			}
			var cfg caddy.Config
			if err := json.Unmarshal(b, &cfg); err != nil {
				t.Fatal(err)
			}
			if err := caddy.Validate(&cfg); c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Errorf("%v, want %q", err, c.want)
			}
		})
	}
}
