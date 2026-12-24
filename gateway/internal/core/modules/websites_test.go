package modules

import (
	"fmt"
	"testing"

	"github.com/deutschland-schild/schild/contract/websites"
)

func TestWebsitesOfProxyAndFallback(t *testing.T) {
	v := NewWebsitesOfConfig(websites.Input{Mode: websites.ModeProxy, SiteHosts: []string{"bücher.example", "www.bücher.example"}})
	if id := v.Resolve("anything"); id != "xn--bcher-kva.example" || v.Source != websites.SourceProxy || v.SeenBySchild() != 1 {
		t.Fatalf("proxy: %q", id)
	}
	d := NewWebsitesOfConfig(websites.Input{Mode: websites.ModeProxy})
	if id := d.Resolve("x"); id != websites.DefaultID {
		t.Fatalf("default: %q", id)
	}
	bad := NewWebsitesOfConfig(websites.Input{Mode: websites.ModeIngress, Blocks: []websites.Block{{Addresses: []string{"a.example"}, Proxies: true}}})
	if bad.Err == nil || len(bad.Websites) != 1 || bad.Websites[0].ID != websites.DefaultID || bad.Source != websites.SourceCaddyfile {
		t.Fatalf("fallback: %v %+v", bad.Err, bad.Websites)
	}
}

// TestOnlyTheBrokenBlockIsDropped: a block that is a config
// error on its own is dropped; the other websites stay (no fallback of the
// whole gateway to "default").
func TestOnlyTheBrokenBlockIsDropped(t *testing.T) {
	v := NewWebsitesOfConfig(websites.Input{Mode: websites.ModeIngress, Blocks: []websites.Block{
		{Addresses: []string{"shop.example"}, Schild: true, Proxies: true},
		{Addresses: []string{"broken.example"}, Proxies: true},
		{Addresses: []string{"blog.example"}, Schild: true, Proxies: true},
	}})
	if v.Err == nil {
		t.Fatal("the derivation error is kept for the report")
	}
	var ids []string
	for _, w := range v.Websites {
		ids = append(ids, w.ID)
	}
	if fmt.Sprint(ids) != "[shop.example blog.example]" {
		t.Fatalf("websites %v", ids)
	}
	if id := v.Resolve("blog.example"); id != "blog.example" {
		t.Fatalf("blog resolves to %q", id)
	}
}
