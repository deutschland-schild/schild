package core

import (
	"slices"

	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
)

// Websites are those of the config that runs (FEAT-04).
func (gw *Gateway) Websites() *modules.WebsitesOfConfig { return gw.websites.Load() }

// UseWebsites puts the websites of a config in force. Requests of the config before have
// theirs from their handler.
func (gw *Gateway) UseWebsites(w *modules.WebsitesOfConfig) { gw.websites.Store(w) }

// websitesOfOwnSites are the websites of an operator who wrote the sites himself: "default" for
// every site without a name, and those of named. Schild does not know the hosts of any of them.
// A request has its website from the handler, and a mere host is one of "default".
func websitesOfOwnSites(named []string) *modules.WebsitesOfConfig {
	w := modules.NewWebsitesOfConfig(websites.Input{Mode: websites.ModeProxy})
	for _, name := range named {
		w.Websites = append(w.Websites, websites.Website{ID: name, Label: name, Hosts: []string{},
			Protection: websites.Protected, Tracked: len(w.Websites) < websites.MaxTracked})
	}
	return w
}

// firstWebsites are the websites of the config the gateway starts with.
func (gw *Gateway) firstWebsites() *modules.WebsitesOfConfig {
	if gw.first == nil {
		return websitesOfOwnSites(gw.opts.NamedWebsites)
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

// warnSettingsLeft says which websites of the config that runs next no longer has, although
// they have settings.
func (gw *Gateway) warnSettingsLeft(next *modules.WebsitesOfConfig) {
	if left := gw.settingsLeft(gw.Websites(), next); len(left) > 0 {
		gw.log.Warn("no website has these names any more, so their browser check and their crawler rules apply to no website. A website has the name in its `schild { name ... }`, without one that of the first host of its block: keep it, or set them again for the new name", "names", left)
	}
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
