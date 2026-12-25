package caddy_config

import (
	"os"

	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// websitesOf are the websites of the Caddyfile text body (nil: the file) from ing and
// err, which ConfigFor.prepare made of it.
func websitesOf(caddyfile string, body []byte, ing *Ingress, err error) *modules.WebsitesOfConfig {
	in := websites.Input{Mode: websites.ModeIngress}
	if ing != nil {
		in.Blocks, err = SiteBlocksOf(caddyfile, body, ing.Check)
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

// WebsiteCount is the number of websites in the Caddyfile at caddyfile ("": none, everything
// is one website). The metrics.db bound of the disk budget grows with it, and preflight runs
// before the gateway exists. A module changes nothing of it.
func WebsiteCount(caddyfile, dataDir string) int {
	if caddyfile == "" {
		return 1
	}
	// A Caddyfile that cannot be read is named by the reading below, and
	// site blocks that cannot be read by their module.
	var body []byte // nil: the file
	text, _ := os.ReadFile(caddyfile)
	if added, _ := ReadSiteBlocksOfModules(dataDir); len(text) > 0 {
		body = added.Behind(text)
	}
	ing, err := ConfigFor{Caddyfile: caddyfile, DataDir: dataDir}.prepare(body)
	return len(websitesOf(caddyfile, body, ing, err).Websites)
}
