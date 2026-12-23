package core

import (
	"errors"
	"fmt"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// The Caddyfile config a module adds behind the Caddyfile of the operator
// (modules.HasCaddyfile).

// additionalCaddyfile is that config for the gateway on dataDir, which every
// start and reload puts behind the Caddyfile. It runs in the process of
// `schild reload` too, where no module of a config is made, so it asks the
// modules of the build.
func additionalCaddyfile(dataDir string) (string, error) {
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

// runningCaddyfile lets the module with the added websites see and replace its part
// of the Caddyfile that runs, and nothing else of the Gateway.
type runningCaddyfile struct{ gw *Gateway }

func (r runningCaddyfile) Additional() (text string, ok bool) {
	running := r.gw.ingress.now()
	return running.additional, running.json != nil
}

func (r runningCaddyfile) LoadAdditional(additional string) (loaded bool, err error) {
	gw := r.gw
	cfg := gw.Config()
	// A reload holds the access lock until it is done, so the load starts from what
	// runs. The module schild holds it for its own check: it is
	// given back before Caddy loads, and a config that came in between makes
	// this load fail (Caddyfile.Replaces).
	unlock := gw.holdLocks()
	defer unlock()
	running := gw.ingress.now()
	if running.json == nil || gw.Draining() {
		return false, errors.New("this gateway is starting or stopping")
	}
	if additional == running.additional {
		return false, nil
	}
	n, err := readCaddyfile(cfg, gw.dataDir, gw.Sites.View(), running.text, additional)
	if err != nil {
		return false, err
	}
	// The added config opens no other port than the Caddyfile of the operator.
	if err := sameListeners(running.json, n.ing.JSON); err != nil {
		return false, err
	}
	unlock()
	if err := gw.loadThroughCaddy(n, running.sha); err != nil {
		return false, fmt.Errorf("load the routes: %w", err)
	}
	return true, nil
}

var _ modules.RunningCaddyfile = runningCaddyfile{}
