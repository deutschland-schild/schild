package caddy_config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_of_config"
)

// WebsitesOfOwnSites are the websites of an operator who wrote the sites for a Caddy of his
// own: names, and websites.DefaultID for every site without one. app has what Caddy made of the
// sites, nil without an HTTP app. The hosts of a website with a name come from there. The one
// "default" lists none, as in proxy mode: a mere host is one of it.
//
// A handler `schild` without a name in handle_errors gets the website of its site block. When
// the block has several, the handler stays with "default", and Err of the result names the block.
// Per-site settings in `schild { waf ... }` are collected into SchildBlocks by website id; two
// handlers of the same website with conflicting settings are refused.
func WebsitesOfOwnSites(app *caddyhttp.App, names []string) (*modules.WebsitesOfConfig, error) {
	found := ownSites{}
	if app != nil {
		for _, name := range slices.Sorted(maps.Keys(app.Servers)) {
			found.readServer(name, app.Servers[name])
		}
	}
	unclear := found.nameErrorPages()
	blocks, err := found.siteBlocks()
	if err != nil {
		return nil, err
	}
	w := modules.NewWebsitesOfConfig(websites.Input{Mode: websites.ModeProxy})
	w.SchildBlocks = blocks
	for _, name := range names {
		w.Websites = append(w.Websites, websites.Website{ID: name, Label: found.labelOf(name), Hosts: found.hostsOf(name),
			Protection: websites.Protected, Tracked: len(w.Websites) < websites.MaxTracked})
	}
	if len(unclear) > 0 {
		w.Err = fmt.Errorf("handle_errors of %s: a `schild` without a name counts for the website %q, because the site block has several websites or shares the handler with others. The access lock of these websites does not hold for it. Write `schild { name ... }` there",
			strings.Join(unclear, " and "), websites.DefaultID)
	}
	return w, nil
}

// siteBlocks collects the per-site `schild { ... }` blocks by website id (mapping unnamed
// handlers to websites.DefaultID). Two handlers of one website must not carry conflicting settings.
func (s *ownSites) siteBlocks() (map[string][]json.RawMessage, error) {
	seen := map[string]json.RawMessage{}
	blocks := map[string][]json.RawMessage{}
	for _, p := range s.places {
		raw := p.handler.SiteBlock()
		if len(raw) == 0 {
			continue
		}
		id := p.handler.WebsiteOfSite()
		if id == "" {
			id = websites.DefaultID
		}
		if prev, ok := seen[id]; ok {
			if !bytes.Equal(prev, raw) {
				return nil, fmt.Errorf("caddyfile: the website %s has two different `schild { ... }` blocks: a website has one, write it once or the same in all of its site blocks", id)
			}
			continue
		}
		seen[id] = raw
		blocks[id] = []json.RawMessage{raw}
	}
	if len(blocks) == 0 {
		return nil, nil
	}
	return blocks, nil
}

// ownSites are the places where a handler `schild` stands in the sites, in their order.
type ownSites struct{ places []ownPlace }

// ownPlace is one of them.
type ownPlace struct {
	handler gateway_of_config.SiteHandler
	server  string
	// block is the same for the routes of one site block of the server (siteBlockKey).
	block string
	// hosts are the hosts of the requests that come here, normalized. nil: of any host, or of
	// one that cannot be read, such as a placeholder.
	hosts []string
	// onError: in handle_errors. shared: in a named route, which several site blocks can invoke.
	onError, shared bool
}

func (s *ownSites) readServer(name string, server *caddyhttp.Server) {
	s.readBlocks(ownPlace{server: name}, server, server.Routes)
	if server.Errors != nil {
		s.readBlocks(ownPlace{server: name, onError: true}, server, server.Errors.Routes)
	}
}

// readBlocks reads the routes on the first level of a server, where each is of one site block.
func (s *ownSites) readBlocks(at ownPlace, server *caddyhttp.Server, routes caddyhttp.RouteList) {
	for _, route := range routes {
		at.block = ""
		if route.Terminal { // as in siteBlockKey
			key, _ := json.Marshal(route.MatcherSets)
			at.block = string(key)
		}
		s.readRoute(at, server, route, nil)
	}
}

// readRoute reads route with all that lies in it. invoked are the named routes around it.
func (s *ownSites) readRoute(at ownPlace, server *caddyhttp.Server, route caddyhttp.Route, invoked []string) {
	if hosts, some := hostsOfMatchers(route.MatcherSets); some {
		at.hosts = hosts
	}
	for _, handler := range route.Handlers {
		switch h := handler.(type) {
		case gateway_of_config.SiteHandler:
			at.handler = h
			s.places = append(s.places, at)
		case *caddyhttp.Subroute:
			for _, inner := range h.Routes {
				s.readRoute(at, server, inner, invoked)
			}
			if h.Errors != nil {
				onError := at
				onError.onError = true
				for _, inner := range h.Errors.Routes {
					s.readRoute(onError, server, inner, invoked)
				}
			}
		case *caddyhttp.Invoke:
			if named := server.NamedRoutes[h.Name]; named != nil && !slices.Contains(invoked, h.Name) {
				inNamed := at
				inNamed.shared = true
				s.readRoute(inNamed, server, *named, append(slices.Clone(invoked), h.Name))
			}
		}
	}
}

// hostsOfMatchers are the hosts that sets let through. some: every set names hosts, so they
// say more than the route around.
func hostsOfMatchers(sets caddyhttp.MatcherSets) (hosts []string, some bool) {
	for _, set := range sets {
		found := false
		for _, matcher := range set {
			var list caddyhttp.MatchHost
			switch m := matcher.(type) {
			case caddyhttp.MatchHost:
				list = m
			case *caddyhttp.MatchHost:
				list = *m
			default:
				continue
			}
			found = true
			for _, host := range list {
				key, ok := hostKey(host)
				if !ok {
					return nil, true
				}
				if !slices.Contains(hosts, key) {
					hosts = append(hosts, key)
				}
			}
		}
		if !found {
			return nil, false
		}
	}
	return hosts, len(sets) > 0
}

// hostKey is a host of Caddy's matcher as the websites list it.
func hostKey(host string) (string, bool) {
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		host = "[" + host + "]" // the matcher has it without
	}
	h, err := websites.ParseAddress(host)
	return h.Key, err == nil && h.Key != ""
}

// nameErrorPages gives the handlers without a name in handle_errors the website of their site
// block. unclear are the blocks where that is not one website, for the operator.
func (s *ownSites) nameErrorPages() (unclear []string) {
	for _, page := range s.places {
		if !page.onError || page.handler.WebsiteOfSite() != "" {
			continue
		}
		var of []string
		for _, p := range s.places {
			if p.onError || p.server != page.server || p.block != page.block {
				continue
			}
			if id := p.handler.WebsiteOfSite(); !slices.Contains(of, id) {
				of = append(of, id)
			}
		}
		named := slices.ContainsFunc(of, func(id string) bool { return id != "" })
		switch {
		case !named: // all of it is "default"
		case len(of) == 1 && !page.shared:
			page.handler.CountFor(of[0])
		default:
			if name := page.name(); !slices.Contains(unclear, name) {
				unclear = append(unclear, name)
			}
		}
	}
	return unclear
}

// name says to the operator which site block the place is in.
func (p ownPlace) name() string {
	if len(p.hosts) == 0 {
		return "the site block without a host on the server " + p.server
	}
	return "the site block " + strings.Join(p.hosts, ", ")
}

// hostsOf are the hosts that belong to the website id alone, in their order. An exception from
// a rule goes by the host, so it must not hold for a site of another website.
func (s *ownSites) hostsOf(id string) []string {
	hosts := []string{}
	for _, p := range s.places {
		if p.handler.WebsiteOfSite() != id {
			continue
		}
		for _, host := range p.hosts {
			if !slices.Contains(hosts, host) && !s.anotherHas(id, host) {
				hosts = append(hosts, host)
			}
		}
	}
	return hosts
}

// labelOf is the first label written for the website id, else the id.
func (s *ownSites) labelOf(id string) string {
	for _, p := range s.places {
		if label := p.handler.LabelOfSite(); label != "" && p.handler.WebsiteOfSite() == id {
			return label
		}
	}
	return id
}

// anotherHas: a request for host, which is one of the website id, can come to another website.
func (s *ownSites) anotherHas(id, host string) bool {
	for _, own := range s.places {
		if own.handler.WebsiteOfSite() != id || !slices.Contains(own.hosts, host) {
			continue
		}
		for _, other := range s.places {
			if other.handler.WebsiteOfSite() == id {
				continue
			}
			// Of the site blocks of one server Caddy takes the one with the narrower host first.
			ordered := other.server == own.server && other.block != own.block
			if len(other.hosts) == 0 && !ordered {
				return true
			}
			for _, pattern := range other.hosts {
				narrower := strings.Count(host, "*") < strings.Count(pattern, "*")
				if hostsOverlap(host, pattern) && !(ordered && narrower) {
					return true
				}
			}
		}
	}
	return false
}

// hostsOverlap: one name can match both hosts, in which a label can be "*".
func hostsOverlap(a, b string) bool {
	return slices.EqualFunc(strings.Split(a, "."), strings.Split(b, "."), func(x, y string) bool { return x == y || x == "*" || y == "*" })
}
