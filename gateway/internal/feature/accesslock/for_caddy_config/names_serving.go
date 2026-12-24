package for_caddy_config

import (
	"fmt"
	"strings"

	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config/site_routes"
)

// blocksServing returns the site blocks that decide which website a name
// one of patterns matches belongs to, in the order of the Caddyfile: the
// blocks with an address that overlaps a pattern, with an address without a
// host, or with an address the check cannot read. A schild handler without
// a website of its own (in a site block without a host and a name, in a
// named route) looks the Host up in the websites, and those come from the
// blocks and their order, which the routes do not show in full.
func blocksServing(blocks []websites.Block, patterns []string, anyName bool) []string {
	var out []string
	for _, b := range blocks {
		serves := anyName
		for _, addr := range b.Addresses {
			h, err := websites.ParseAddress(addr)
			if err != nil || h.ID() == websites.AnyID {
				serves = true
				break
			}
			for _, q := range patterns {
				if hostsOverlap(h.Key, q) {
					serves = true
				}
			}
		}
		if serves {
			out = append(out, fmt.Sprintf("%s\x00%v\x00%v\x00%s", strings.ToLower(strings.Join(b.Addresses, " ")), b.Schild, b.Proxies, b.Name))
		}
	}
	return out
}

// websitesServing returns the websites with a host that overlaps a pattern,
// in their order, each with its hosts. A name that two wildcard hosts match
// equally well belongs to the earlier website, and the order of the websites
// is the order of their first blocks: a new first block that shares no name
// with a locked website can still move another website in front of it.
func websitesServing(ws []websites.Website, patterns []string, anyName bool) []string {
	var out []string
	for _, w := range ws {
		if anyName || namesOverlap(w.Hosts, patterns) {
			out = append(out, w.ID+"\x00"+strings.Join(w.Hosts, " "))
		}
	}
	return out
}

// namesOverlap reports whether a host of a matcher, a TLS policy or a list
// of names may stand for a name one of patterns matches. It says yes when
// it cannot say no: a name it cannot read, a placeholder, a name that ends
// in a dot (Caddy keeps the dot, the websites drop it).
func namesOverlap(names, patterns []string) bool {
	for _, h := range names {
		p, err := websites.ParseAddress(site_routes.AddressOfHost(h))
		if err != nil || p.ID() == websites.AnyID || strings.ContainsAny(h, "{}") || strings.HasSuffix(h, ".") {
			return true
		}
		for _, q := range patterns {
			if hostsOverlap(p.Key, q) {
				return true
			}
			// For Caddy "a.b." has three labels, the last one empty, and
			// "a.*.*" matches it. The websites read it as "a.b".
			if short, ok := strings.CutSuffix(p.Key, ".*"); ok && hostsOverlap(short, q) {
				return true
			}
		}
	}
	return false
}

// hostsOverlap reports whether one name can match both host patterns. "*"
// stands for one label.
func hostsOverlap(a, b string) bool {
	al, bl := strings.Split(strings.ToLower(a), "."), strings.Split(strings.ToLower(b), ".")
	if len(al) != len(bl) {
		return false
	}
	for i := range al {
		if al[i] != bl[i] && al[i] != "*" && bl[i] != "*" {
			return false
		}
	}
	return true
}
