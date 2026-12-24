package core

import (
	"slices"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
)

// checkLocked refuses a config that takes a website with an access lock or a
// maintenance mode out of how it is served. Called while the changes are paused.
func (gw *Gateway) checkLocked(running caddy_config.InForce, next *caddy_config.CheckedCaddyfile) error {
	return running.CheckLockedWebsites(gw.lockedWebsites(), gw.Sites.View(), next)
}

// lockedWebsites lists the ids with an access lock or a maintenance mode,
// sorted.
func (gw *Gateway) lockedWebsites() []string {
	var ids []string
	for _, m := range gw.modules.Load().locksWebsites {
		ids = append(ids, m.LockedWebsites()...)
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// settingsLeft names the websites of cur that next no longer has and that
// have settings that follow the name of the website, such as a browser check or
// a crawler rule: nothing refuses the change.
func (gw *Gateway) settingsLeft(cur, next *sites.View) []string {
	var out []string
	with := gw.modules.Load().hasWebsiteSettings
	for _, w := range cur.Websites() {
		if _, ok := next.Website(w.ID); ok {
			continue
		}
		if slices.ContainsFunc(with, func(m modules.HasWebsiteSettings) bool { return m.HasSettings(w.ID) }) {
			out = append(out, w.ID)
		}
	}
	return out
}
