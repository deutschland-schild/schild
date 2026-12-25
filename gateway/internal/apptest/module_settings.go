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
		"geo":       fmt.Sprintf(`{"db_path": %q}`, geoDatabase),
		"allowlist": `{"entries": [{"ip": "192.0.2.10", "label": "Testlab admin", "level": "no_block", "expires": "never"}]}`,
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
// LoadModulesWith.
func (h *Harness) AllModuleSettings() map[string]string {
	all := maps.Clone(h.ownSettings)
	maps.Copy(all, h.ModuleSettings)
	return all
}

// withDashboardAddress is settings with DashAddr as the address of the dashboard, unless
// they name one. JSON that is no object stays as it is: the module refuses it.
func (h *Harness) withDashboardAddress(settings map[string]string) map[string]string {
	dashboard := map[string]any{}
	if raw := settings["dashboard"]; raw != "" && json.Unmarshal([]byte(raw), &dashboard) != nil {
		return settings
	}
	if dashboard["listen"] == nil {
		dashboard["listen"] = h.DashAddr
	}
	with, err := json.Marshal(dashboard)
	if err != nil {
		h.T.Fatal(err)
	}
	all := map[string]string{}
	maps.Copy(all, settings)
	all["dashboard"] = string(with)
	return all
}
