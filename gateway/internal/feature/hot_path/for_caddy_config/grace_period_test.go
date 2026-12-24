package for_caddy_config

import (
	"reflect"
	"testing"
)

func TestBoundStop(t *testing.T) {
	inHTTP := func(http map[string]any) map[string]any {
		return map[string]any{"apps": map[string]any{"http": http}}
	}
	for name, c := range map[string]struct{ config, want map[string]any }{
		"no value":                {inHTTP(map[string]any{}), inHTTP(map[string]any{"grace_period": "30s"})},
		"a value of the operator": {inHTTP(map[string]any{"grace_period": float64(5e9)}), inHTTP(map[string]any{"grace_period": float64(5e9)})},
		"the value of a group":    {inHTTP(map[string]any{"grace_period": "45s"}), inHTTP(map[string]any{"grace_period": "45s"})},
		"no server":               {map[string]any{"apps": map[string]any{}}, map[string]any{"apps": map[string]any{}}},
	} {
		BoundStop(c.config)
		if !reflect.DeepEqual(c.config, c.want) {
			t.Errorf("%s: %v", name, c.config)
		}
	}
}
