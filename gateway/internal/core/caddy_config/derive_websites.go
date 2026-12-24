package caddy_config

import (
	"os"
	"sort"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// DeriveWebsites are the websites of cfg (FEAT-04): the site blocks of the Caddyfile, or the
// one website in front of upstream.url. loaded are the modules, which change the config the
// websites are read from.
func DeriveWebsites(cfg *config.Site, dataDir string, loaded map[string]modules.SchildServiceFactory) *modules.WebsitesOfConfig {
	if !cfg.CaddyIngress() {
		return modules.NewWebsitesOfConfig(websites.Input{Mode: websites.ModeProxy, SiteHosts: cfg.Upstream.SiteHosts})
	}
	// A Caddyfile that cannot be read is named by the reading below, and
	// routes that cannot be read by the look of the routes.
	var body []byte // nil: the file
	text, _ := os.ReadFile(cfg.Ingress.Caddyfile)
	if additional, _ := AdditionalCaddyfile(dataDir); len(text) > 0 {
		body = WithAdditionalCaddyfile(text, additional)
	}
	ing, err := ConfigFor{Site: cfg, DataDir: dataDir, Loaded: loaded}.prepare(body)
	return websitesOf(cfg, body, ing, err)
}

// websitesOf are the websites of the Caddyfile text body (nil: the file) from ing and
// err, which ConfigFor.prepare made of it.
func websitesOf(cfg *config.Site, body []byte, ing *Ingress, err error) *modules.WebsitesOfConfig {
	in := websites.Input{Mode: websites.ModeIngress}
	if ing != nil {
		in.Blocks, err = SiteBlocksOf(cfg.Ingress.Caddyfile, body, ing.Check)
	}
	w := modules.NewWebsitesOfConfig(in)
	if err != nil && w.Err == nil {
		w = modules.NewWebsitesOfConfig(websites.Input{Mode: websites.ModeProxy})
		w.Source, w.Blocks, w.Err = websites.SourceCaddyfile, in.Blocks, err
	}
	return w
}

// NotDerived: the Caddyfile gave no websites, everything counts as one.
func NotDerived(w *modules.WebsitesOfConfig) bool {
	return w.Err != nil && len(w.Websites) == 1 && w.Websites[0].ID == websites.DefaultID
}

// WebsiteCount is the number of websites of cfg (the metrics.db bound of
// the disk budget grows with it; preflight runs before the gateway exists). A module
// changes nothing of it.
func WebsiteCount(cfg *config.Site, dataDir string) int {
	return len(DeriveWebsites(cfg, dataDir, nil).Websites)
}

// WebsiteSettingsLeft lists the ids under websites of schild.yaml that no
// website of the config has, sorted (FEAT-02, FEAT-04, contracts/website-scope.md section
// 3: a warning at the start and at every load, never an error). A website
// that says `schild off` in all its site blocks counts as none: schild sees no
// request of it.
func WebsiteSettingsLeft(cfg *config.Site, of *modules.WebsitesOfConfig) []string {
	var left []string
	for id := range cfg.Websites {
		if w, ok := of.Website(id); !ok || w.Protection == websites.Unprotected {
			left = append(left, id)
		}
	}
	sort.Strings(left)
	return left
}
