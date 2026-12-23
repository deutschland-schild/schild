// Package config_file reads schild.yaml, for the gateway and for the commands of the host
// that work next to it.
package config_file

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	contractroot "github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/config"
)

// Path is the schild.yaml every command uses: the flag, else $SCHILD_CONFIG, else
// /etc/schild/schild.yaml.
func Path(flagValue string, getenv func(string) string) string {
	if flagValue != "" {
		return flagValue
	}
	if p := getenv(config.SitePathEnv); p != "" {
		return p
	}
	return config.SitePathDefault
}

// Load loads schild.yaml and returns the parsed config and its JSON map. Without a path
// it is $SCHILD_CONFIG, else /etc/schild/schild.yaml. A .json file is a config of Caddy,
// which has the content of schild.yaml in apps.schild.site.
func Load(path string) (*config.Site, map[string]any, error) {
	path = Path(path, os.Getenv)
	if !isCaddyJSON(path) {
		return Parse(path, nil)
	}
	app, err := schildApp(path)
	if err != nil {
		return nil, nil, err
	}
	if len(app.Site) == 0 {
		return nil, nil, fmt.Errorf("%s: apps.schild.site is missing", path)
	}
	return Parse(path, app.Site)
}

// ModuleSettings fills settings from the JSON of the module name in the config of Caddy at
// path (apps.schild.modules.<name>), for a command that runs next to the gateway. A
// schild.yaml has no settings of modules: settings stays as it is. The caller sets the
// defaults and checks the result, as the module does.
func ModuleSettings(path, name string, settings any) error {
	path = Path(path, os.Getenv)
	if !isCaddyJSON(path) {
		return nil
	}
	app, err := schildApp(path)
	if err != nil || len(app.Modules[name]) == 0 {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(app.Modules[name]))
	d.DisallowUnknownFields()
	if err := d.Decode(settings); err != nil {
		return fmt.Errorf("%s: apps.schild.modules.%s: %w", path, name, err)
	}
	return nil
}

// RunsModule reports whether the config at path runs the module name, as far as the build
// has it: a schild.yaml and a config of Caddy without a list run all modules.
func RunsModule(path, name string) (bool, error) {
	path = Path(path, os.Getenv)
	if !isCaddyJSON(path) {
		return true, nil
	}
	app, err := schildApp(path)
	if err != nil {
		return false, err
	}
	_, listed := app.Modules[name]
	return listed || app.Modules == nil, nil
}

// ModulesJSON is the JSON of every module in the config of Caddy at path, by the name in
// apps.schild.modules. A schild.yaml has none.
func ModulesJSON(path string) (map[string]json.RawMessage, error) {
	path = Path(path, os.Getenv)
	if !isCaddyJSON(path) {
		return nil, nil
	}
	app, err := schildApp(path)
	return app.Modules, err
}

func isCaddyJSON(path string) bool { return strings.EqualFold(filepath.Ext(path), ".json") }

// schildAppJSON is what the commands and the adapter read of the app schild.
type schildAppJSON struct {
	ConfigFile string                     `json:"config_file"`
	Site       json.RawMessage            `json:"site"`
	Modules    map[string]json.RawMessage `json:"modules"`
}

type caddyJSON struct {
	Apps struct {
		Schild *schildAppJSON `json:"schild"`
	} `json:"apps"`
}

func schildApp(path string) (schildAppJSON, error) {
	var file caddyJSON
	b, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(b, &file)
	}
	if err != nil {
		return schildAppJSON{}, fmt.Errorf("%s: %w", path, err)
	}
	if file.Apps.Schild == nil {
		return schildAppJSON{}, nil
	}
	return *file.Apps.Schild, nil
}

// AdapterInput is what the adapter makes a config of Caddy from.
type AdapterInput struct {
	Path string // of the schild.yaml
	Site []byte // its content
	// Modules is the JSON of the modules by their name (apps.schild.modules), nil when
	// the input has none.
	Modules map[string]json.RawMessage
}

// ReadAdapterInput reads body, the file at path: a schild.yaml, or a config of Caddy that
// the adapter made and somebody put settings of modules into. Such settings can change the
// rest of the config, as those of a group do with the storage of the certificates. So
// the adapter takes schild.yaml and the modules from it and makes the rest anew.
func ReadAdapterInput(path string, body []byte) (AdapterInput, error) {
	var file caddyJSON
	if json.Unmarshal(body, &file) != nil || file.Apps.Schild == nil {
		return AdapterInput{Path: path, Site: body}, nil // a schild.yaml has no apps
	}
	app := file.Apps.Schild
	if len(app.Site) == 0 {
		return AdapterInput{}, fmt.Errorf("%s: apps.schild.site is missing", path)
	}
	if app.ConfigFile != "" {
		path = app.ConfigFile
	}
	return AdapterInput{Path: path, Site: app.Site, Modules: app.Modules}, nil
}

// Parse is Load with b in place of the file's text when b is
// non-nil (nil: read the file). The oversize limit is the one
// config.LoadSite applies.
func Parse(path string, b []byte) (*config.Site, map[string]any, error) {
	path = Path(path, os.Getenv)
	if b == nil {
		var err error
		if b, err = os.ReadFile(path); err != nil {
			return nil, nil, err
		}
	} else if len(b) > contractroot.MaxConfigBytes {
		return nil, nil, contractroot.Errf(contractroot.CodeOversize, "%s: %d bytes", path, len(b))
	}
	cfg, err := config.ParseSite(b)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	j, err := config.YAMLToJSON(b)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	var m map[string]any
	if err := json.Unmarshal(j, &m); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, m, nil
}

// DataDir resolves the data directory to an absolute path.
func DataDir(cfg *config.Site, override string) string {
	dir := cfg.Storage.Path
	if v := os.Getenv("SCHILD_DATA_DIR"); v != "" {
		dir = v
	}
	if override != "" {
		dir = override
	}
	if abs, err := filepath.Abs(dir); err == nil {
		return abs
	}
	return dir // the working directory is gone
}
