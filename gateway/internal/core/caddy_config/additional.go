package caddy_config

import (
	"fmt"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// AdditionalCaddyfile is the config a module adds for the gateway on dataDir, which every
// start and reload puts behind the Caddyfile. It runs in the process of
// `schild reload` too, where no module of a config is made, so it asks the
// modules of the build.
func AdditionalCaddyfile(dataDir string) (string, error) {
	m, err := caddyfileModule(caddymodule.Modules())
	if m == nil || err != nil {
		return "", err
	}
	return m.Caddyfile(dataDir)
}

// caddyfileModule is the one module of build with such config, nil for none.
func caddyfileModule(build map[string]modules.SchildServiceFactory) (modules.HasCaddyfile, error) {
	var found modules.HasCaddyfile
	for _, m := range build {
		h, ok := m.(modules.HasCaddyfile)
		if !ok {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("the build has two modules that add to the Caddyfile, and only one may: %T, %T", found, h)
		}
		found = h
	}
	return found, nil
}
