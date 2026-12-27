package modules

import (
	"encoding/json"

	"github.com/deutschland-schild/schild/contract/websites"
)

// WebsitesOfConfig are the websites of one config of Caddy (FEAT-04). They never change: a
// reload brings others.
//
// A request has its website from the site block Caddy chose (hot_path.RequestFacts). Set
// answers the questions about a website by its name, and about a name of a host.
type WebsitesOfConfig struct {
	*websites.Set
	Source string // websites.SourceCaddyfile or websites.SourceProxy
	// Blocks are the site blocks they come from, in the order of the Caddyfile, also those
	// that are no website. nil without a Caddyfile.
	Blocks []websites.Block
	// Err says why a block is no website, or why the one website "default" stands for all:
	// the gateway serves and counts all the same. With SchildCore.OwnSites it names the error
	// pages whose website is not clear.
	Err error
	// SchildBlocks are the settings in `schild { ... }`, by the id of the website, as JSON
	// that the core does not read: a module takes its own out of them. A website has one for
	// each `schild` with settings in its site blocks, in no order. Those of a site block
	// without a website are under "". The name is not in them, it is the id.
	//
	// Every module sees all of them, so no setting there may be a secret.
	SchildBlocks map[string][]json.RawMessage
}

// NewWebsitesOfConfig are the websites of in. A block that is an error on its own is left
// out and the others stay. When that does not help either, everything is the one website
// websites.DefaultID.
func NewWebsitesOfConfig(in websites.Input) *WebsitesOfConfig {
	w := &WebsitesOfConfig{Source: websites.SourceCaddyfile, Blocks: in.Blocks}
	if in.Mode == websites.ModeProxy {
		w.Source = websites.SourceProxy
	}
	if w.Set, w.Err = websites.Derive(in); w.Err == nil {
		return w
	}
	if in.Mode == websites.ModeIngress {
		w.Set = withoutBrokenBlocks(in)
	}
	if w.Set == nil {
		w.Set, _ = websites.Derive(websites.Input{Mode: websites.ModeProxy})
	}
	return w
}

// withoutBrokenBlocks are the websites of the blocks that are no error on their own, such
// as an address that does not parse. nil when none is left or the rest still is an error.
func withoutBrokenBlocks(in websites.Input) *websites.Set {
	keep := in
	keep.Blocks = nil
	for _, b := range in.Blocks {
		one := in
		one.Blocks = []websites.Block{b}
		if _, err := websites.Derive(one); err == nil {
			keep.Blocks = append(keep.Blocks, b)
		}
	}
	if len(keep.Blocks) == 0 {
		return nil
	}
	set, err := websites.Derive(keep)
	if err != nil {
		return nil
	}
	return set
}

// ProtectedIDs are the ids of the websites whose requests schild sees.
func (w *WebsitesOfConfig) ProtectedIDs() []string {
	var ids []string
	for _, website := range w.Websites {
		if website.Protection != websites.Unprotected {
			ids = append(ids, website.ID)
		}
	}
	return ids
}

// SeenBySchild is the number of websites whose requests reach schild: not those that say
// `schild off` in every site block.
func (w *WebsitesOfConfig) SeenBySchild() int { return len(w.ProtectedIDs()) }
