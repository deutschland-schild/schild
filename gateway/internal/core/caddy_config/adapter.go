package caddy_config

import (
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Adapt turns the Caddyfile body, read from path, into the Caddy JSON that serves it
// (`--adapter schild`): the websites with the changes of the modules, the app schild with the
// settings of the global option and the text it was made from, and the admin API on a socket
// only the user of schild opens. It reads files and changes none.
func Adapt(path string, body []byte) (cfgJSON []byte, warnings []string, err error) {
	if !utf8.Valid(body) {
		// It travels as JSON, which would replace such a byte.
		return nil, nil, fmt.Errorf("%s is not valid UTF-8", path)
	}
	adapted, _, err := adaptCaddyfile(path, body)
	if err != nil {
		return nil, nil, err
	}
	app, err := schildAppIn(adapted)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	app.SetDefaults()
	if err := app.Check(); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	app.Modules = caddymodule.WithAllModules(app.Modules)
	loaded, err := caddymodule.LoadModules(app.Modules)
	if err != nil {
		return nil, nil, err
	}
	if err := caddymodule.CheckHandler(); err != nil {
		return nil, nil, err
	}
	dataDir := app.DataDirectory("")
	n, warnings, err := checkedForStart(path, body, dataDir, loaded)
	if err != nil {
		return nil, warnings, err
	}
	app.Caddyfile = n.Caddyfile("")
	if cfgJSON, err = app.addTo(n.Ingress.JSON, dataDir); err != nil {
		return nil, warnings, err
	}
	if err := CheckModuleListeners(app.GatewaySettings, loaded); err != nil {
		return nil, warnings, err
	}
	if err := checkNoWebsiteOn(append(listenersOfGateway(app.GatewaySettings), listenersOfModules(loaded)...), cfgJSON); err != nil {
		return nil, warnings, err
	}
	return cfgJSON, warnings, nil
}

// checkedForStart is the Caddyfile and the site blocks of the modules behind it, checked, with
// the website of each site block.
func checkedForStart(path string, text []byte, dataDir string, loaded map[string]modules.SchildServiceFactory) (*CheckedCaddyfile, []string, error) {
	var warnings []string
	added, err := SiteBlocksOrRefusal(path, dataDir)
	if errors.Is(err, ErrKeptCaddyfile) {
		return nil, nil, fmt.Errorf("ingress: %w", err)
	}
	if err != nil {
		warnings = append(warnings, err.Error())
	}
	f := ConfigFor{Caddyfile: path, DataDir: dataDir, Loaded: loaded}
	added, leftOut := f.withoutNewAddresses(text, added)
	if leftOut != nil {
		warnings = append(warnings, linesOf(leftOut)...)
	}
	n, err := f.CheckCaddyfile(text, added)
	if n.Ingress != nil {
		warnings = append(warnings, n.Ingress.Check.Warnings...)
	}
	if err != nil {
		return nil, warnings, fmt.Errorf("ingress: %w", err)
	}
	for _, p := range DNSTokenProblems(n.Ingress.JSON) {
		warnings = append(warnings, p+"; schild serves the certificates it holds and obtains or renews none that needs this token")
	}
	if n.Websites.Err != nil {
		warnings = append(warnings, "a Caddyfile block is no website (dropped), the other websites stay: "+n.Websites.Err.Error())
	}
	return n, warnings, nil
}

// WithSchild is the config cfgJSON of the sites with the app schild for a gateway that runs:
// its settings, the Caddyfile file and the settings of its modules.
func WithSchild(cfgJSON []byte, settings SettingsOfConfig, dataDir string, file *Caddyfile) ([]byte, error) {
	return schildApp{GatewaySettings: settings.Gateway, Caddyfile: file, Modules: settings.Modules}.addTo(cfgJSON, dataDir)
}

// addTo adds to the Caddy config of the sites what makes it a config of schild: the app
// schild, and the admin API on a socket that only the user of schild opens.
func (app schildApp) addTo(cfgJSON []byte, dataDir string) ([]byte, error) {
	var m map[string]any
	if err := json.Unmarshal(cfgJSON, &m); err != nil {
		return nil, err
	}
	m["admin"] = map[string]any{
		"listen": "unix/" + host_commands.SocketPath(dataDir) + "|0600",
		// The files of the operator are the configuration. A stored copy
		// would be a second one.
		"config": map[string]any{"persist": false},
	}
	apps, _ := m["apps"].(map[string]any)
	if apps == nil {
		apps = map[string]any{}
		m["apps"] = apps
	}
	apps["schild"] = app
	return json.Marshal(m)
}

// SettingsOfConfig are all settings of schild in one config.
type SettingsOfConfig struct {
	Gateway gateway_settings.GatewaySettings
	Modules map[string]json.RawMessage // by their name in apps.schild.modules
}

// With is the config cfgJSON of the sites (nil: they are not known) with the settings in it.
func (s SettingsOfConfig) With(cfgJSON []byte) ([]byte, error) {
	var config map[string]any
	if cfgJSON != nil {
		if err := json.Unmarshal(cfgJSON, &config); err != nil {
			return nil, err
		}
	}
	apps, _ := config["apps"].(map[string]any)
	if apps == nil {
		apps = map[string]any{}
	}
	if config == nil {
		config = map[string]any{}
	}
	config["apps"] = apps
	apps["schild"] = json.RawMessage(s.JSON())
	return json.Marshal(config)
}

// JSON are the settings as they stand in apps.schild, always in the same order.
func (s SettingsOfConfig) JSON() []byte {
	text, _ := json.Marshal(schildApp{GatewaySettings: s.Gateway, Modules: s.Modules}) // of valid JSON
	return text
}
