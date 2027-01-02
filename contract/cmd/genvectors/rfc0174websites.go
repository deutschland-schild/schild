//go:build !release

package main

import (
	"strings"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/vectors"
)

// genWebsiteDeriveNames: `schild { name ... }` (RFC-0174). A website is its name.
func genWebsiteDeriveNames(g *gen) {
	const c = "website-derive"
	const P, PA = "protected", "partial"
	ctx := vectors.Context{}
	in := func(blocks ...any) map[string]any { return map[string]any{"mode": "ingress", "blocks": blocks} }
	ok := func(name, desc string, in map[string]any, sites []map[string]any, resolved ...any) {
		r := map[string]any{"websites": sites}
		if resolved != nil {
			r["resolved"] = resolved
		}
		g.addResult(c, name, true, "", desc, ctx, mustJSON(in), in, r)
	}
	bad := func(name string, code contract.Code, desc string, in map[string]any) {
		g.add(c, name, false, code, desc, ctx, mustJSON(in), in)
	}

	m := in(named("intranet", "intern.example.org"), blk(true, true, "shop.example.org"))
	m["resolve"] = []string{"intern.example.org", "shop.example.org"}
	ok("name", "RFC-0174: a block with a name is the website of that name, whatever its hosts are; a block without one has the name of its first host.",
		m, []map[string]any{site("intranet", "intranet", P, true, "intern.example.org"), site("shop.example.org", "shop.example.org", P, true, "shop.example.org")},
		"intranet", "shop.example.org")
	ok("name-of-several-blocks", "RFC-0174: blocks with the same name are one website, also when they share no host.",
		in(named("shop", "shop.example.org"), blk(true, true, "verein.example"), named("shop", "laden.example.net")),
		[]map[string]any{site("shop", "shop", P, true, "shop.example.org", "laden.example.net"), site("verein.example", "verein.example", P, true, "verein.example")})
	m = in(blk(true, true, "example.org"), named("admin", "example.org:8443"), named("api", "example.org/api/*"))
	m["resolve"] = []string{"example.org", "example.org:8443"}
	ok("name-shares-a-host", "RFC-0174: blocks with a name are not joined with others by a host. Caddy tells such websites apart by port and path; a Host header alone names the earliest of them.",
		m, []map[string]any{site("example.org", "example.org", P, true, "example.org"), site("admin", "admin", P, true, "example.org"), site("api", "api", P, true, "example.org")},
		"example.org", "example.org")
	ok("name-of-another-block", "RFC-0174: a name that is the first host of a block without one is the same website.",
		in(blk(true, true, "example.org"), named("example.org", "example.net"), off("http://example.org")),
		[]map[string]any{site("example.org", "example.org", PA, true, "example.org", "example.net")})
	ok("name-without-host", "RFC-0174: a block without a host may have a name.",
		in(named("rest", ":8080")), []map[string]any{site("rest", "rest", P, true)})

	bad("name-and-off", contract.CodeConfig, "RFC-0174: schild off takes no name.", func() map[string]any {
		b := off("example.org")
		b["name"] = "shop"
		return in(b)
	}())
	bad("name-reserved", contract.CodeSchema, "RFC-0174: default is the website of proxy mode.", in(named("default", "example.org")))
	bad("name-underscore", contract.CodeSchema, "RFC-0174: _any and _other are ids schild gives itself; a name has no underscore.", in(named("_any", "example.org")))
	bad("name-upper-case", contract.CodeSchema, "RFC-0174: a name is in lower case.", in(named("Intranet", "example.org")))
	bad("name-empty", contract.CodeSchema, "RFC-0174: an empty name is no name.", in(named("", "example.org")))

	// `schild { label ... }`: the display name, apart from the id.
	labelled := func(b map[string]any, label string) map[string]any {
		b["label"] = label
		return b
	}
	m = in(labelled(named("shop", "neu.example.org", "shop.example.org"), "neu.example.org"), blk(true, true, "verein.example"))
	m["resolve"] = []string{"neu.example.org", "shop.example.org"}
	ok("label", "A label is what the dashboards show; the id stays the name.",
		m, []map[string]any{site("shop", "neu.example.org", P, true, "neu.example.org", "shop.example.org"), site("verein.example", "verein.example", P, true, "verein.example")},
		"shop", "shop")
	ok("label-without-name", "A label does not name the website: without a name the id is still that of the first host.",
		in(labelled(blk(true, true, "shop.example.org"), "Lädchen am Markt")),
		[]map[string]any{site("shop.example.org", "Lädchen am Markt", P, true, "shop.example.org")})
	ok("label-of-several-blocks", "Of several blocks of one website the first label in file order counts.",
		in(named("shop", "a.example.org"), labelled(named("shop", "b.example.org"), "Shop"), labelled(named("shop", "c.example.org"), "Laden")),
		[]map[string]any{site("shop", "Shop", P, true, "a.example.org", "b.example.org", "c.example.org")})
	ok("label-of-two-websites", "Two websites may have the same label: nothing is found by it.",
		in(labelled(named("a", "a.example.org"), "Shop"), labelled(named("b", "b.example.org"), "Shop")),
		[]map[string]any{site("a", "Shop", P, true, "a.example.org"), site("b", "Shop", P, true, "b.example.org")})
	bad("label-and-off", contract.CodeConfig, "schild off takes no label.", in(labelled(off("example.org"), "Shop")))
	bad("label-empty", contract.CodeSchema, "An empty label is no label.", in(labelled(named("shop", "example.org"), "")))
	bad("label-too-long", contract.CodeSchema, "A label has at most 100 characters.", in(labelled(named("shop", "example.org"), strings.Repeat("ä", 101))))
	bad("label-space", contract.CodeSchema, "A label has no space at either end.", in(labelled(named("shop", "example.org"), "Shop ")))
	bad("label-hidden-character", contract.CodeSchema, "A label has no character that turns the direction of text.", in(labelled(named("shop", "example.org"), "shop\u202egro")))
}
