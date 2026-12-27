//go:build !release

package apptest

import (
	"encoding/json"
	"fmt"
	"maps"
)

func (h *Harness) setModuleSettings(o Options, geoDatabase string) {
	h.ModuleSettings = map[string]string{}
	maps.Copy(h.ModuleSettings, o.ModuleSettings)
	h.ownSettings = map[string]string{
		"geo":       fmt.Sprintf(`{"database_file": %q}`, geoDatabase),
		"allowlist": `{"entries": [{"address": "192.0.2.10", "label": "Testlab admin", "level": "no_block", "expires": "never"}]}`,
	}
	if o.Without != "schild.waf" {
		rules, err := o.rulesJSON(h.Dir)
		if err != nil {
			h.T.Fatal(err)
		}
		h.ownSettings["waf"] = rules
	}
	if o.Without != "schild.metrics" {
		h.ownSettings["metrics"] = fmt.Sprintf(`{"listen": %q}`, h.MetricsAddr)
	}
	if h.AgentAddr != "" {
		h.ownSettings["agentapi"] = fmt.Sprintf(`{"listen": %q}`, h.AgentAddr)
	}
}

// AllModuleSettings are ModuleSettings and what the harness sets itself, for
// LoadModulesWith: whole modules, the address of the dashboard and the application behind the
// gateway, unless ModuleSettings have their own.
func (h *Harness) AllModuleSettings() map[string]string {
	all := maps.Clone(h.ownSettings)
	maps.Copy(all, h.ModuleSettings)
	h.setUnlessSet(all, "dashboard", "listen", h.DashAddr)
	if h.IngressAddr == "" { // as `schild proxy` does
		h.setUnlessSet(all, "bots", "robots_upstream", h.Backend.URL)
		h.setUnlessSet(all, "hot_path", "expose_server_headers", true)
	}
	return all
}

// setUnlessSet gives the module name the value for key. JSON that is no object stays as it is:
// the module refuses it.
func (h *Harness) setUnlessSet(all map[string]string, name, key string, value any) {
	settings := map[string]any{}
	if raw := all[name]; raw != "" && json.Unmarshal([]byte(raw), &settings) != nil {
		return
	}
	if settings[key] != nil {
		return
	}
	settings[key] = value
	with, err := json.Marshal(settings)
	if err != nil {
		h.T.Fatal(err)
	}
	all[name] = string(with)
}
