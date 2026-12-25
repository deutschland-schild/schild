package core

import (
	"slices"

	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Websites are those of the config that runs (FEAT-04).
func (gw *Gateway) Websites() *modules.WebsitesOfConfig { return gw.websites.Load() }

// UseWebsites puts the websites of a config in force. Requests of the config before have
// theirs from their handler.
func (gw *Gateway) UseWebsites(w *modules.WebsitesOfConfig) { gw.websites.Store(w) }

// firstWebsites are the websites of the config the gateway starts with. Without a Caddyfile
// everything is the one website "default".
func (gw *Gateway) firstWebsites() *modules.WebsitesOfConfig {
	if gw.first == nil {
		return modules.NewWebsitesOfConfig(websites.Input{Mode: websites.ModeProxy})
	}
	w := gw.first.Websites
	switch {
	case caddy_config.NotDerived(w):
		gw.log.Warn("websites not derived from the Caddyfile, counting everything as one website", "err", w.Err)
	case w.Err != nil:
		gw.log.Warn("a Caddyfile block is no website (dropped), the other websites stay", "err", w.Err, "count", len(w.Websites))
	default:
		gw.log.Info("websites", "count", len(w.Websites))
	}
	return w
}

// settingsLeft names the websites of cur that next no longer has and that
// have settings that follow the name of the website, such as a browser check or
// a crawler rule: nothing refuses the change.
func (gw *Gateway) settingsLeft(cur, next *modules.WebsitesOfConfig) []string {
	var out []string
	with := gw.modules.Load().hasWebsiteSettings
	for _, w := range cur.Websites {
		if _, ok := next.Website(w.ID); ok {
			continue
		}
		if slices.ContainsFunc(with, func(m modules.HasWebsiteSettings) bool { return m.HasSettings(w.ID) }) {
			out = append(out, w.ID)
		}
	}
	return out
}
