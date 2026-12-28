package internal

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/deutschland-schild/schild/gateway/feature/settings_introspection"
	"github.com/deutschland-schild/schild/gateway/internal/lib/caddyfile_settings"
)

// ListModule lists the settings of the module schild.<name> with its defaults. given are its lines
// in the Caddyfile, as JSON.
type ListModule func(name string, given json.RawMessage) ([]caddyfile_settings.Listed, error)

// settingsOfSchild are the settings in the block schild of the global options. config is
// SchildCore.SettingsJSON, changeable what the modules say themselves.
func settingsOfSchild(config []byte, listModule ListModule, changeable []settings_introspection.IntrospectedSetting) ([]setting, error) {
	var gateway map[string]json.RawMessage
	if err := json.Unmarshal(config, &gateway); err != nil {
		return nil, err
	}
	var modules map[string]json.RawMessage
	if err := json.Unmarshal(gateway["modules"], &modules); err != nil {
		return nil, err
	}
	var all []setting
	for _, name := range []string{"profile", "node_name", "data_dir", "health"} {
		var value string
		if raw, ok := gateway[name]; ok {
			if err := json.Unmarshal(raw, &value); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
		}
		all = append(all, shownSetting(settingName{Area: areaSchild, Path: name}, value, sourceUnknown))
	}
	said := map[string]settings_introspection.IntrospectedSetting{}
	for _, one := range changeable {
		said[one.Path] = one
	}
	for _, name := range slices.Sorted(maps.Keys(modules)) {
		listed, err := listModule(name, modules[name])
		if err != nil {
			return nil, err
		}
		for _, one := range listed {
			path := strings.TrimSuffix(name+"."+one.Path, ".")
			from := fromDefault
			if one.Given {
				from = fromCaddyfile
			}
			if s, ok := said[path]; ok {
				delete(said, path)
				one.Value = s.Value
				if s.Changed {
					from = fromDashboard
				}
			}
			id := settingName{Area: areaSchild, Path: path}
			if one.Secret && one.Value != "" {
				raw, _ := json.Marshal(one.Value) // a string
				all = append(all, hiddenSetting(id, raw, from))
				continue
			}
			all = append(all, shownSetting(id, one.Value, from))
		}
	}
	// What the config does not have at all, such as a rate limit made in the dashboard.
	for _, path := range slices.Sorted(maps.Keys(said)) {
		from := fromDefault
		if said[path].Changed {
			from = fromDashboard
		}
		all = append(all, shownSetting(settingName{Area: areaSchild, Path: path}, said[path].Value, from))
	}
	slices.SortStableFunc(all[4:], func(a, b setting) int { // the gateway itself stays in front
		return cmp.Compare(moduleOf(a.Path), moduleOf(b.Path))
	})
	return all, nil
}

func moduleOf(path string) string {
	module, _, _ := strings.Cut(path, ".")
	return module
}
