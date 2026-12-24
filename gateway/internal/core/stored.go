package core

import (
	"encoding/json"

	"github.com/deutschland-schild/schild/contract/config"
)

// siteOf validates the config of the file. What people changed is not in it
// (moduleSet.changeSettings).
func siteOf(base map[string]any) (*config.Site, error) {
	b, err := json.Marshal(base)
	if err != nil {
		return nil, err
	}
	return config.ParseSiteJSON(b)
}
