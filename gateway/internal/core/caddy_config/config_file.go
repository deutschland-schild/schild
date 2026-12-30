package caddy_config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"

	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
)

// The config of a gateway is a Caddyfile, whose global option schild has the settings. A Caddy
// built with the plugin can have its config in JSON instead: a file that ends in .json.

// schildApp is the app schild in Caddy's JSON, apps.schild.
type schildApp struct {
	gateway_settings.GatewaySettings
	Caddyfile *Caddyfile `json:"caddyfile,omitempty"`
	// Modules are the settings of the modules by their name.
	Modules map[string]json.RawMessage `json:"modules"`
}

// LoadSettings reads the settings of the gateway from the config at path, with their defaults,
// and checks them. Without a path it is $SCHILD_CONFIG, else the default one.
func LoadSettings(path string) (gateway_settings.GatewaySettings, error) {
	path = gateway_settings.ConfigPath(path, os.Getenv)
	app, err := schildAppOf(path)
	if err != nil {
		return app.GatewaySettings, err
	}
	return app.checkedSettings(path)
}

// ParseSettings is LoadSettings for the Caddyfile text, which shall be written to path.
func ParseSettings(path string, text []byte) (gateway_settings.GatewaySettings, error) {
	cfgJSON, _, err := adaptCaddyfile(path, text)
	if err != nil {
		return gateway_settings.GatewaySettings{}, err
	}
	app, err := schildAppIn(cfgJSON)
	if err != nil {
		return app.GatewaySettings, fmt.Errorf("%s: %w", path, err)
	}
	return app.checkedSettings(path)
}

func (app schildApp) checkedSettings(path string) (gateway_settings.GatewaySettings, error) {
	app.SetDefaults()
	if err := app.Check(); err != nil {
		return app.GatewaySettings, fmt.Errorf("%s: %w", path, err)
	}
	return app.GatewaySettings, nil
}

// ModuleSettings fills settings from the JSON of the module name in the config at path
// (apps.schild.modules.<name>), for a command that runs next to the gateway. The caller sets
// the defaults and checks the result, as the module does.
func ModuleSettings(path, name string, settings any) error {
	path = gateway_settings.ConfigPath(path, os.Getenv)
	app, err := schildAppOf(path)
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

// CaddyfileAt is path when a Caddyfile is there, and "" for a JSON of Caddy.
func CaddyfileAt(path string) string {
	if path = gateway_settings.ConfigPath(path, os.Getenv); !isCaddyJSON(path) {
		return path
	}
	return ""
}

func isCaddyJSON(path string) bool { return strings.EqualFold(filepath.Ext(path), ".json") }

// schildAppOf is the app schild in the config at path, empty when it names none.
func schildAppOf(path string) (schildApp, error) {
	var cfgJSON []byte
	var err error
	if isCaddyJSON(path) {
		cfgJSON, err = os.ReadFile(path)
	} else {
		cfgJSON, _, err = ReadCaddyfile(path)
	}
	if err != nil {
		return schildApp{}, err
	}
	app, err := schildAppIn(cfgJSON)
	if err != nil {
		return app, fmt.Errorf("%s: %w", path, err)
	}
	return app, nil
}

// schildAppIn is schildAppOf for the JSON of Caddy.
func schildAppIn(cfgJSON []byte) (schildApp, error) {
	var file struct {
		Apps struct {
			Schild schildApp `json:"schild"`
		} `json:"apps"`
	}
	err := json.Unmarshal(cfgJSON, &file)
	return file.Apps.Schild, err
}

// HasGlobalOptions reports whether the Caddyfile at path begins with a block of global options.
// Caddy takes one such block only.
func HasGlobalOptions(path string) (bool, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	tokens, err := caddyfile.Tokenize(text, path)
	if errors.Is(err, io.EOF) || err == nil && len(tokens) == 0 { // an empty file
		return false, nil
	}
	if err != nil || tokens[0].Text == "{" {
		return err == nil, err
	}
	blocks, err := caddyfile.Parse(path, text) // an import may bring them
	return len(blocks) > 0 && len(blocks[0].Keys) == 0, err
}
