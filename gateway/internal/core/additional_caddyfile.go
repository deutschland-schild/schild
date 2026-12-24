package core

import (
	"errors"
	"fmt"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// runningCaddyfile lets the module with the added websites see and replace its part
// of the Caddyfile that runs, and nothing else of the Gateway.
type runningCaddyfile struct{ gw *Gateway }

func (r runningCaddyfile) Additional() (text string, ok bool) {
	running := r.gw.ingress.Now()
	return running.Additional, running.JSON != nil
}

func (r runningCaddyfile) LoadAdditional(additional string) (loaded bool, err error) {
	next, replaces, err := r.gw.readAdditional(additional)
	if err != nil || next == nil {
		return false, err
	}
	// The load pauses the changes again, for its own check (CheckLoad). A config that came
	// in between makes it fail (Caddyfile.Replaces).
	if err := r.gw.loadThroughCaddy(next, replaces); err != nil {
		return false, fmt.Errorf("load the routes: %w", err)
	}
	return true, nil
}

// readAdditional reads the running Caddyfile of the operator with additional behind it.
// replaces is the SHA-256 of what runs. next is nil when additional runs already.
func (gw *Gateway) readAdditional(additional string) (next *caddy_config.CheckedCaddyfile, replaces string, err error) {
	cfg := gw.Config()
	// A reload pauses the changes until it is through. So this waits for its end, and
	// starts from what runs then.
	defer resumeChanges(gw.pauseChanges())
	running := gw.ingress.Now()
	if running.JSON == nil || gw.Draining() {
		return nil, "", errors.New("this gateway is starting or stopping")
	}
	if additional == running.Additional {
		return nil, "", nil
	}
	next, err = caddy_config.CheckCaddyfileWithWebsites(cfg, gw.dataDir, gw.membership, gw.Sites.View(), gw.maxTrackedWebsites(), running.Text, additional)
	if err != nil {
		return nil, "", err
	}
	// The added config opens no other port than the Caddyfile of the operator.
	if err := running.CheckSameListeners(next.Ingress.JSON); err != nil {
		return nil, "", err
	}
	return next, running.SHA, nil
}

var _ modules.RunningCaddyfile = runningCaddyfile{}
