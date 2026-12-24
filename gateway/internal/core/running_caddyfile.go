package core

import (
	"errors"
	"fmt"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// runningCaddyfile lets a module see and replace the site blocks it added to the Caddyfile
// that runs, and nothing else of the Gateway.
type runningCaddyfile struct {
	gw     *Gateway
	module string // its ID
}

func (r runningCaddyfile) AddedSiteBlocks() (text string, ok bool) {
	running := r.gw.ingress.Now()
	return running.SiteBlocksOfModules[r.module], running.JSON != nil
}

func (r runningCaddyfile) LoadSiteBlocks(text string) (loaded bool, err error) {
	next, replaces, err := r.gw.checkSiteBlocksOf(r.module, text)
	if err != nil || next == nil {
		return false, err
	}
	// The load pauses the changes again, for its own check (CheckLoad). A config that came
	// in between makes it fail (Caddyfile.Replaces).
	if err := r.gw.loadThroughCaddy(next, replaces); err != nil {
		return false, fmt.Errorf("load the site blocks of the module %s: %w", r.module, err)
	}
	return true, nil
}

// checkSiteBlocksOf checks what runs with text as the site blocks of module. replaces is the
// SHA-256 of what runs. next is nil when text runs already.
func (gw *Gateway) checkSiteBlocksOf(module, text string) (next *caddy_config.CheckedCaddyfile, replaces string, err error) {
	cfg := gw.Config()
	// A reload pauses the changes until it is through. So this waits for its end, and
	// starts from what runs then.
	defer resumeChanges(gw.pauseChanges())
	running := gw.ingress.Now()
	if running.JSON == nil || gw.leaving.Load() {
		return nil, "", errors.New("this gateway is starting or stopping")
	}
	if text == running.SiteBlocksOfModules[module] {
		return nil, "", nil
	}
	next, err = gw.configFor(cfg, gw.modules.Load().factories).CheckCaddyfile(running.Text, running.SiteBlocksOfModules.With(module, text))
	if err != nil {
		return nil, "", err
	}
	// A file the Caddyfile imports may have changed since it was loaded. Its new ports come
	// with `schild reload`.
	if err := running.CheckSameListeners(next.Ingress.JSON); err != nil {
		return nil, "", err
	}
	return next, running.SHA, nil
}

var _ modules.RunningCaddyfile = runningCaddyfile{}
