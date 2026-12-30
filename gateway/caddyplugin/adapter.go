package caddyplugin

import (
	"os"
	"path/filepath"

	"github.com/caddyserver/caddy/v2/caddyconfig"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
)

func init() {
	caddyconfig.RegisterAdapter("schild", adapter{})
}

// adapter is the config adapter `--adapter schild`: it reads a Caddyfile
// and gives the Caddy JSON that serves it (caddy_config.Adapt).
type adapter struct{}

// Adapt is called by Caddy when it reads the Caddyfile.
func (adapter) Adapt(body []byte, options map[string]any) ([]byte, []caddyconfig.Warning, error) {
	file, _ := options["filename"].(string)
	path, err := filepath.Abs(gateway_settings.ConfigPath(file, os.Getenv))
	if err != nil {
		return nil, nil, err
	}
	cfg, warnings, err := caddy_config.Adapt(path, body)
	var out []caddyconfig.Warning
	for _, w := range warnings {
		out = append(out, caddyconfig.Warning{File: file, Message: w})
	}
	return cfg, out, err
}
