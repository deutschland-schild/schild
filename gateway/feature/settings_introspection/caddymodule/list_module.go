package caddymodule

import (
	"encoding/json"
	"fmt"
	"reflect"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/lib/caddyfile_settings"
)

// hasDefaults is the config of a module that fills in what the Caddyfile leaves out.
type hasDefaults interface{ SetDefaults() }

// listModule is internal.ListModule. It reads the settings off a copy of the module, which is
// filled as Caddy fills the real one and never starts.
func listModule(name string, given json.RawMessage) ([]caddyfile_settings.Listed, error) {
	info, err := caddy.GetModule("schild." + name)
	if err != nil {
		return nil, err
	}
	module := info.New()
	if len(given) > 0 {
		if err := json.Unmarshal(given, module); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	if m, ok := module.(hasDefaults); ok {
		m.SetDefaults()
	}
	return caddyfile_settings.List(reflect.ValueOf(module), given), nil
}
