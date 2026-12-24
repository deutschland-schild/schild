package caddy_config

import (
	"os"
	"sort"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
)

// DeriveWebsites derives the websites of cfg (v0.5, FEAT-04): the Caddyfile site
// blocks in ingress mode, upstream.site_hosts in proxy mode. prev is the view a
// running gateway has (sites.NewViewAfter), nil at a start. maxTracked websites
// have numbers of their own (0: the default); it changes nothing else. loaded are the
// modules, which change the config the websites are read from.
func DeriveWebsites(cfg *config.Site, dataDir string, loaded map[string]modules.SchildServiceFactory, prev *sites.View, maxTracked int) *sites.View {
	if !cfg.CaddyIngress() {
		return deriveWebsitesOf(cfg, dataDir, loaded, prev, maxTracked, nil)
	}
	// A Caddyfile that cannot be read is named by the reading below, and
	// routes that cannot be read by the look of the routes.
	text, _ := os.ReadFile(cfg.Ingress.Caddyfile)
	additional, _ := AdditionalCaddyfile(dataDir)
	if len(text) == 0 {
		return deriveWebsitesOf(cfg, dataDir, loaded, prev, maxTracked, nil)
	}
	return deriveWebsitesOf(cfg, dataDir, loaded, prev, maxTracked, WithAdditionalCaddyfile(text, additional))
}

// deriveWebsitesOf is DeriveWebsites with body in place of the Caddyfile's
// text (nil: the file).
func deriveWebsitesOf(cfg *config.Site, dataDir string, loaded map[string]modules.SchildServiceFactory, prev *sites.View, maxTracked int, body []byte) *sites.View {
	if !cfg.CaddyIngress() {
		return sites.NewView(websites.Input{Mode: websites.ModeProxy, SiteHosts: cfg.Upstream.SiteHosts, MaxTracked: maxTracked})
	}
	ing, err := ConfigFor{Site: cfg, DataDir: dataDir, Loaded: loaded}.prepare(body)
	return websitesOf(cfg, body, ing, err, prev, maxTracked)
}

// websitesOf derives the websites of the Caddyfile text body (nil: the file) from ing and
// err, which ConfigFor.prepare made of it.
func websitesOf(cfg *config.Site, body []byte, ing *Ingress, err error, prev *sites.View, maxTracked int) *sites.View {
	in := websites.Input{Mode: websites.ModeIngress, UnprotectedSites: cfg.Ingress.UnprotectedSites, MaxTracked: maxTracked}
	if ing != nil {
		in.Blocks, err = SiteBlocksOf(cfg.Ingress.Caddyfile, body, ing.Check)
	}
	v := sites.NewViewAfter(prev, in)
	if err != nil && v.Err == nil {
		v = sites.NewView(websites.Input{Mode: websites.ModeProxy, MaxTracked: maxTracked})
		v.Source = websites.SourceCaddyfile
		v.Err = err
	}
	v.Blocks = in.Blocks
	return v
}

// NotDerived: the Caddyfile gave no websites, everything counts as one.
func NotDerived(v *sites.View) bool {
	return v.Err != nil && len(v.Websites()) == 1 && v.Websites()[0].ID == websites.DefaultID
}

// WebsiteCount is the number of websites of cfg (the metrics.db bound of
// the disk budget grows with it; preflight runs before the gateway exists). A module
// changes nothing of it.
func WebsiteCount(cfg *config.Site, dataDir string) int {
	return len(DeriveWebsites(cfg, dataDir, nil, nil, 0).Websites())
}

// WebsiteSettingsLeft lists the ids under websites of schild.yaml that no
// website of the view has, sorted (FEAT-02, FEAT-04, contracts/website-scope.md section
// 3: a warning at the start and at every load, never an error). A website
// that is only in ingress.unprotected_sites counts as none: schild sees no
// request of it.
func WebsiteSettingsLeft(cfg *config.Site, v *sites.View) []string {
	var left []string
	for id := range cfg.Websites {
		if w, ok := v.Website(id); !ok || w.Protection == websites.Unprotected {
			left = append(left, id)
		}
	}
	sort.Strings(left)
	return left
}
