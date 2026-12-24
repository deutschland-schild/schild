package core

import (
	"context"
	"strings"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/lib/body_temp"
)

// The phase helpers of New, in the order it calls them. Wiring stays
// explicit (no init()); each phase only fills the fields of Gateway that the
// phases after it read.

// prepareBodyTemp empties the temp space of bodies.
func (gw *Gateway) prepareBodyTemp() error {
	if !gw.opts.BodyTemp {
		return nil
	}
	n, err := body_temp.Prepare(gw.dataDir)
	if err != nil {
		return err
	}
	if n > 0 {
		gw.log.Info("removed temp files of request bodies from an earlier process", "files", n)
	}
	return nil
}

// prepareServices warns about the effective configuration and makes the
// services every later phase reports to: the websites.
func (gw *Gateway) prepareServices(cfg *config.Site) error {
	if cfg.Profile == "test" {
		gw.log.Warn("TEST PROFILE: nothing is blocked, every source only records what it would block. Never use this outside the test lab or the live test on own projects.")
	}
	gw.UseWebsites(gw.firstWebsites(cfg))
	if left := caddy_config.WebsiteSettingsLeft(cfg, gw.Websites()); len(left) > 0 {
		gw.log.Warn("schild.yaml has settings under websites for an id that no website has; they apply to no website. A website is named by the first host of its block", "ids", strings.Join(left, ", "))
	}
	return nil
}

// wireManagement makes the modules and puts them to work.
func (gw *Gateway) wireManagement(ctx context.Context) error {
	set, err := gw.makeModules(ctx, gw.opts.Modules, nil)
	if err != nil {
		return err
	}
	gw.useModules(ctx, set)
	gw.recordSchildYAML(ctx)
	return nil
}
