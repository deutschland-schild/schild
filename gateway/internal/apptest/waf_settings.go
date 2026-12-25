//go:build !release

package apptest

import (
	"fmt"
	"maps"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/deutschland-schild/schild/contract/config"
)

// rulesJSON is Rules as the settings of the module waf.
func (o Options) rulesJSON(dir string) (string, error) {
	// A test that wants updates sets its own crowdsec section in Rules.
	rules := strings.ReplaceAll(o.Rules, "{rules.d}", strconv.Quote(filepath.Join(dir, "rules.d")))
	if !strings.Contains(o.Rules, "crowdsec:") {
		rules += "  crowdsec: {auto_update: false}\n"
	}
	if !strings.Contains(o.Rules, "local:") {
		rules += fmt.Sprintf("  local: {dir: %q}\n", filepath.Join(dir, "rules.d"))
	}
	rules += "  eval_timeout_ms: 5000\n" // a busy machine
	raw, err := config.YAMLToJSON([]byte(rules))
	return string(raw), err
}

// withoutHub gives the module waf settings when a test has none for it: tests never reach
// the real hub.
func withoutHub(settings map[string]string) map[string]string {
	if settings["waf"] != "" {
		return settings
	}
	with := map[string]string{"waf": `{"eval_timeout_ms":5000,"crowdsec":{"auto_update":false}}`}
	maps.Copy(with, settings)
	return with
}
