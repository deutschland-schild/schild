package core

import (
	"slices"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Websites are those of the config that runs (FEAT-04).
func (gw *Gateway) Websites() *modules.WebsitesOfConfig { return gw.websites.Load() }

// UseWebsites puts the websites of a config in force. Requests of the config before have
// theirs from their handler.
func (gw *Gateway) UseWebsites(w *modules.WebsitesOfConfig) { gw.websites.Store(w) }

// firstWebsites are the websites of the config the gateway starts with. A Caddyfile
// that cannot be read gives the one website "default" (the adapter
// refuses it anyway).
func (gw *Gateway) firstWebsites(cfg *config.Site) *modules.WebsitesOfConfig {
	var w *modules.WebsitesOfConfig
	if gw.first != nil {
		w = gw.first.Websites
	} else {
		w = caddy_config.DeriveWebsites(cfg, gw.dataDir, gw.opts.Modules.Factories)
	}
	if !cfg.CaddyIngress() {
		return w
	}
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
