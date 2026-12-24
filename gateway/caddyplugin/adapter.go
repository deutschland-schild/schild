package caddyplugin

import (
	"github.com/caddyserver/caddy/v2/caddyconfig"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
)

func init() {
	caddyconfig.RegisterAdapter("schild", adapter{})
}

// adapter is the config adapter `--adapter schild`: it reads a schild.yaml
// and gives the Caddy JSON that serves it (caddy_config.AdaptSchildYAML).
type adapter struct{}

// Adapt is called by Caddy when it reads a schild.yaml.
func (adapter) Adapt(body []byte, options map[string]any) ([]byte, []caddyconfig.Warning, error) {
	file, _ := options["filename"].(string)
	cfg, warnings, err := caddy_config.AdaptSchildYAML(resolveConfigPath(file), body)
	var out []caddyconfig.Warning
	for _, w := range warnings {
		out = append(out, caddyconfig.Warning{File: file, Message: w})
	}
	return cfg, out, err
}
