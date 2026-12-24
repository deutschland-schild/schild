package caddy_config

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
)

// changeByModules lets every module change its part of next. The order is always the same,
// because the config is made twice and has to come out the same (Caddyfile.Digest).
func (f ConfigFor) changeByModules(next map[string]any) error {
	for _, id := range slices.Sorted(maps.Keys(f.Loaded)) {
		m, ok := f.Loaded[id].(modules.ChangesCaddyConfig)
		if !ok {
			continue
		}
		if err := m.ChangeCaddyConfig(next, modules.CaddyConfigFor{Site: f.Site, DataDir: f.DataDir}); err != nil {
			return fmt.Errorf("module %s: %w", id, err)
		}
	}
	return nil
}

// checksOfModules is what the modules say about a config.
type checksOfModules struct {
	warnings []string
	// refusals has a line for everything that a module refuses, err the same with the names
	// of the modules, nil for a config that all of them take.
	refusals []string
	err      error
}

// checkByModules lets every module check next, which all of them have changed before, also
// when one refuses it: one look shows all. websites are those of next.
func (f ConfigFor) checkByModules(next, running []byte, websites *sites.View) (found checksOfModules) {
	of := modules.CaddyConfigFor{Site: f.Site, DataDir: f.DataDir, Websites: websites}
	if running != nil {
		of.RunningWebsites = f.RunningWebsites
	}
	for _, id := range slices.Sorted(maps.Keys(f.Loaded)) {
		m, ok := f.Loaded[id].(modules.ChecksCaddyConfig)
		if !ok {
			continue
		}
		warnings, err := m.CheckCaddyConfig(next, running, of)
		found.warnings = append(found.warnings, warnings...)
		if err != nil {
			refusals := linesOf(err)
			found.refusals = append(found.refusals, refusals...)
			found.err = errors.Join(found.err, fmt.Errorf("module %s: %s", id, strings.Join(refusals, "; ")))
		}
	}
	return found
}

// CheckUnknownSites asks the modules about a reload to a config whose sites the operator
// wrote in the JSON of Caddy.
func (f ConfigFor) CheckUnknownSites() error {
	of := modules.CaddyConfigFor{Site: f.Site, DataDir: f.DataDir, RunningWebsites: f.RunningWebsites}
	for _, id := range slices.Sorted(maps.Keys(f.Loaded)) {
		if m, ok := f.Loaded[id].(modules.ChecksUnknownSites); ok {
			if err := m.CheckUnknownSites(of); err != nil {
				return fmt.Errorf("module %s: %w", id, err)
			}
		}
	}
	return nil
}

// linesOf is the text of each error in an errors.Join, and that of err for any other.
func linesOf(err error) []string {
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		return []string{err.Error()}
	}
	var lines []string
	for _, e := range joined.Unwrap() {
		lines = append(lines, linesOf(e)...)
	}
	return lines
}
