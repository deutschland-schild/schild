package caddy_config

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"

	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config/site_routes"
)

// SiteBlocks returns the site blocks of the operator's Caddyfile in file
// order as contract/websites blocks (FEAT-04): the addresses as written (after
// imports and environment placeholders), Schild and Proxies from the
// directive check.
//
// Each block is adapted on its own (with the global options and the named
// routes of the file) and read with site_routes, so a block is judged by
// what it serves itself. Matching the routes of the whole adapted config by
// host joined blocks that share a host on different listeners: an http
// block that only redirects made the https block of the same host count
// as "without schild". A block
// that cannot be adapted alone falls back to the routes of chk that serve
// one of its hosts on the same listener kind.
func SiteBlocks(path string, chk CaddyfileCheck) ([]websites.Block, error) {
	return SiteBlocksOf(path, nil, chk)
}

// SiteBlocksOf is SiteBlocks for body as the Caddyfile at path; a nil body
// is read from path.
func SiteBlocksOf(path string, body []byte, chk CaddyfileCheck) ([]websites.Block, error) {
	if body == nil {
		var err error
		if body, err = os.ReadFile(path); err != nil {
			return nil, fmt.Errorf("caddyfile: %w", err)
		}
	}
	sbs, err := caddyfile.Parse(path, body)
	if err != nil {
		return nil, fmt.Errorf("caddyfile %s: %w", path, err)
	}
	var out []websites.Block
	for i, sb := range sbs {
		keys := sb.GetKeysText()
		if sb.IsNamedRoute || len(keys) == 0 {
			continue // global options, named routes
		}
		b, found, err := blockAlone(path, sbs, i)
		if err != nil {
			found = routesOfBlock(keys, chk)
			b = blockFromSites(found)
		}
		b.Addresses = keys
		if b.Name, err = nameOfBlock(found); err != nil {
			return nil, fmt.Errorf("caddyfile %s: site block %s: %w", path, strings.Join(keys, ", "), err)
		}
		if b.Label, err = labelOfBlock(found); err != nil {
			return nil, fmt.Errorf("caddyfile %s: site block %s: %w", path, strings.Join(keys, ", "), err)
		}
		out = append(out, b)
	}
	return out, nil
}

// blockAlone adapts block idx of the Caddyfile together with the global
// options block and every named route, and checks the result. It returns the routes too.
func blockAlone(path string, sbs []caddyfile.ServerBlock, idx int) (websites.Block, []site_routes.SiteRoute, error) {
	if idx >= len(sbs) {
		return websites.Block{}, nil, fmt.Errorf("caddyfile: block %d", idx)
	}
	var keep []caddyfile.ServerBlock
	for i, sb := range sbs {
		switch {
		case i == 0 && len(sb.Keys) == 0: // global options
		case sb.IsNamedRoute:
		case i == idx:
		default:
			continue
		}
		// A copy: Setup rewrites the tokens of the blocks it gets. Parsing
		// the file again for every block took time with the square of the
		// number of blocks.
		keep = append(keep, copyBlock(sb))
	}
	ad := caddyconfig.GetAdapter("caddyfile")
	if ad == nil {
		return websites.Block{}, nil, fmt.Errorf("caddyfile: adapter not compiled in")
	}
	cf, ok := ad.(caddyfile.Adapter)
	if !ok || cf.ServerType == nil {
		return websites.Block{}, nil, fmt.Errorf("caddyfile: unexpected adapter")
	}
	cfg, _, err := cf.ServerType.Setup(keep, map[string]any{"filename": path})
	if err != nil {
		return websites.Block{}, nil, err
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return websites.Block{}, nil, err
	}
	found, err := site_routes.Read(raw)
	if err != nil {
		return websites.Block{}, nil, err
	}
	b := blockFromSites(found)
	// Proxies is any backend (contract: the block reaches a backend), also
	// one behind schild; SiteRoute lists only the unguarded ones.
	b.Proxies = b.Proxies || reachesBackend(raw)
	return b, found, nil
}

// copyBlock copies a parsed block with its tokens.
func copyBlock(sb caddyfile.ServerBlock) caddyfile.ServerBlock {
	out := sb
	out.Keys = append([]caddyfile.Token(nil), sb.Keys...)
	out.Segments = make([]caddyfile.Segment, len(sb.Segments))
	for i, seg := range sb.Segments {
		out.Segments[i] = append(caddyfile.Segment(nil), seg...)
	}
	return out
}

// BindWebsites gives every schild handler in the routes of a site block the
// website of that block (FEAT-04), so everything schild does for a website goes
// by the site block Caddy chose, never by a second reading of the Host. The website is
// the name a schild handler of the block has already, or the one the hosts of its route
// belong to in set ("" for none or more than one, see websites.Set.RouteWebsite). In a site
// block without a host and a name the handlers read the Host: a name of a locked website
// stays locked there too. A Host names one website only, so such a block is refused next to
// a host of several websites: the lock of all but the first of them would not hold there.
//
// A named route is for several site blocks, and a schild handler in it reads the Host too,
// as long as no website has a name: a host belongs to one website then. With a name one
// host can be in two websites. Then each website gets a copy of the named routes it
// invokes, with its own handlers (websiteRoutes).
func BindWebsites(cfgJSON []byte, set *websites.Set) ([]byte, error) {
	var m map[string]any
	if err := json.Unmarshal(cfgJSON, &m); err != nil {
		return nil, fmt.Errorf("caddyfile: adapted config: %w", err)
	}
	apps, _ := m["apps"].(map[string]any)
	httpApp, _ := apps["http"].(map[string]any)
	servers, _ := httpApp["servers"].(map[string]any)
	withNames := websiteIn(servers) != ""
	for _, v := range servers {
		if srv, ok := v.(map[string]any); ok {
			if err := bindServer(srv, set, withNames); err != nil {
				return nil, err
			}
		}
	}
	return json.Marshal(m)
}

// schildBlocksOf are the settings in the `schild { ... }` of the site blocks, for
// WebsitesOfConfig.SchildBlocks. In cfgJSON the websites are bound (BindWebsites).
func schildBlocksOf(cfgJSON []byte) (map[string][]json.RawMessage, error) {
	var config struct {
		Apps struct {
			HTTP map[string]any `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(cfgJSON, &config); err != nil {
		return nil, fmt.Errorf("caddyfile: adapted config: %w", err)
	}
	blocks := map[string][]json.RawMessage{}
	var failed error
	eachHandler(config.Apps.HTTP, func(handler map[string]any) {
		if handler["handler"] != "schild" {
			return
		}
		website, _ := handler["website"].(string)
		settings := maps.Clone(handler)
		delete(settings, "handler")
		delete(settings, "website")
		delete(settings, "label")
		if len(settings) == 0 {
			return
		}
		block, err := json.Marshal(settings)
		failed = errors.Join(failed, err)
		blocks[website] = append(blocks[website], block)
	})
	return blocks, failed
}

// bindServer is BindWebsites for one server. withNames: a website of the config has a name.
func bindServer(srv map[string]any, set *websites.Set, withNames bool) error {
	routes, _ := srv["routes"].([]any)
	if e, ok := srv["errors"].(map[string]any); ok {
		ofErrors, _ := e["routes"].([]any)
		routes = append(slices.Clone(routes), ofErrors...)
	}
	// The routes of a site block, those of its handle_errors too, have the same matcher. The
	// name can stand in any of them.
	nameOf := map[string]string{}
	for _, x := range routes {
		r, _ := x.(map[string]any)
		if name := websiteIn(r["handle"]); name != "" {
			nameOf[siteBlockKey(r)] = name
		}
	}
	var named map[string]any // none to copy
	if withNames {
		named, _ = srv["named_routes"].(map[string]any)
	}
	of := websiteRoutes{named: named, copies: map[string]string{}}
	shared, sharedBy := hostOfSeveralWebsites(set)
	for _, x := range routes {
		r, _ := x.(map[string]any)
		id := nameOf[siteBlockKey(r)]
		if id == "" {
			id = set.RouteWebsite(hostsOfRoute(r))
		}
		if id == "" {
			if shared != "" && of.runsSchild(r["handle"], map[string]bool{}) {
				return fmt.Errorf("caddyfile: the host %s is in the websites %s, and %s has no website: schild goes by the Host of a request there and cannot tell them apart, so the access lock of one of them would not hold. Give it a website of its own with `schild { name ... }`",
					shared, strings.Join(sharedBy, " and "), siteBlockOfRoute(srv, r))
			}
			continue
		}
		if err := of.setWebsite(r["handle"], id); err != nil {
			return err
		}
	}
	of.dropUnused(routes)
	return nil
}

// hostOfSeveralWebsites is the first host that a second website of set has too, with the
// two, "" without one. Only a website with a name shares a host with another.
func hostOfSeveralWebsites(set *websites.Set) (host string, ids []string) {
	of := map[string]string{}
	for _, w := range set.Websites {
		for _, h := range w.Hosts {
			if first, taken := of[h]; taken {
				return h, []string{first, w.ID}
			}
			of[h] = w.ID
		}
	}
	return "", nil
}

// siteBlockOfRoute says to the operator which site block of a server the route is of.
func siteBlockOfRoute(srv, route map[string]any) string {
	if hosts := hostsOfRoute(route); len(hosts) > 0 {
		return "the site block " + strings.Join(hosts, ", ")
	}
	var addresses []string
	listen, _ := srv["listen"].([]any)
	for _, address := range listen {
		addresses = append(addresses, fmt.Sprint(address))
	}
	return "the site block without a host on " + strings.Join(addresses, ", ")
}

// siteBlockKey is the same for the routes of one site block of a server, and another for
// those of another one (site_routes: a block without a host can lie there as several routes
// that do not end the request).
func siteBlockKey(route map[string]any) string {
	if route["terminal"] != true {
		return ""
	}
	key, _ := json.Marshal(route["match"])
	return string(key)
}

func hostsOfRoute(route map[string]any) []string {
	var hosts []string
	sets, _ := route["match"].([]any)
	for _, set := range sets {
		ms, _ := set.(map[string]any)
		hs, _ := ms["host"].([]any)
		for _, h := range hs {
			if s, ok := h.(string); ok {
				hosts = append(hosts, s)
			}
		}
	}
	return hosts
}

// websiteIn is the website of a schild handler in v that has one, "" without.
func websiteIn(v any) string {
	id := ""
	eachHandler(v, func(handler map[string]any) {
		if name, ok := handler["website"].(string); ok && handler["handler"] == "schild" {
			id = name
		}
	})
	return id
}

// eachHandler calls do for every handler in v, however deep.
func eachHandler(v any, do func(handler map[string]any)) {
	switch t := v.(type) {
	case map[string]any:
		if _, ok := t["handler"].(string); ok {
			do(t)
		}
		for _, c := range t {
			eachHandler(c, do)
		}
	case []any:
		for _, c := range t {
			eachHandler(c, do)
		}
	}
}

// websiteRoutes makes the copies of the named routes of a server for its websites. Only a
// named route that leads to a schild handler gets copies.
type websiteRoutes struct {
	named map[string]any
	// copies are the names of the copies made, and of the routes they are of.
	copies map[string]string
}

// setWebsite sets the website of every schild handler in v that has none, and lets v invoke
// the named routes of that website.
func (of websiteRoutes) setWebsite(v any, id string) (err error) {
	eachHandler(v, func(handler map[string]any) {
		name, _ := handler["name"].(string)
		switch {
		case handler["handler"] == "schild" && handler["website"] == nil:
			handler["website"] = id
		case handler["handler"] == "invoke" && err == nil && of.leadsToSchild(name, map[string]bool{}):
			handler["name"], err = of.copyFor(name, id)
		}
	})
	return err
}

// copyFor is the name of the copy of the named route name for the website id. It is the same
// whatever other websites there are: the routes of a locked website may not change with them.
func (of websiteRoutes) copyFor(name, id string) (string, error) {
	copied := name + " (website " + id + ")"
	if of.copies[copied] == name {
		return copied, nil
	}
	if of.named[copied] != nil {
		return "", fmt.Errorf("caddyfile: the name of the named route &(%s) is the one schild gives the route &(%s) of the website %s: rename it", copied, name, id)
	}
	text, err := json.Marshal(of.named[name])
	if err != nil {
		return "", err
	}
	var route any
	if err := json.Unmarshal(text, &route); err != nil {
		return "", err
	}
	// Known before its handlers are looked at: a named route can invoke itself.
	of.named[copied], of.copies[copied] = route, name
	return copied, of.setWebsite(route, id)
}

// leadsToSchild reports whether the named route name has a schild handler, or invokes a
// route that has one. seen are the routes looked at.
func (of websiteRoutes) leadsToSchild(name string, seen map[string]bool) bool {
	if seen[name] || of.named[name] == nil {
		return false
	}
	seen[name] = true
	return of.runsSchild(of.named[name], seen)
}

// runsSchild reports whether v has a schild handler, or invokes a named route that leads to
// one. seen are the named routes looked at.
func (of websiteRoutes) runsSchild(v any, seen map[string]bool) bool {
	found := false
	eachHandler(v, func(handler map[string]any) {
		invoked, _ := handler["name"].(string)
		found = found || handler["handler"] == "schild" || handler["handler"] == "invoke" && of.leadsToSchild(invoked, seen)
	})
	return found
}

// dropUnused takes out the named routes that have copies and that no route of the server
// invokes any more: Caddy would run the health checks of their backends for nothing.
func (of websiteRoutes) dropUnused(routes []any) {
	used := map[string]bool{}
	var use func(v any)
	use = func(v any) {
		eachHandler(v, func(handler map[string]any) {
			if name, _ := handler["name"].(string); handler["handler"] == "invoke" && !used[name] {
				used[name] = true
				use(of.named[name])
			}
		})
	}
	use(routes)
	for _, original := range of.copies {
		if !used[original] {
			delete(of.named, original)
		}
	}
}

// reachesBackend reports whether an adapted config has a reverse_proxy
// handler (php_fastcgi adapts to one) in the routes of its HTTP servers,
// also inside a named route the block invokes.
func reachesBackend(cfgJSON []byte) bool {
	var c struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes      json.RawMessage            `json:"routes"`
					Errors      json.RawMessage            `json:"errors"`
					NamedRoutes map[string]json.RawMessage `json:"named_routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if json.Unmarshal(cfgJSON, &c) != nil {
		return false
	}
	for _, srv := range c.Apps.HTTP.Servers {
		// Named routes are in the config whether this block invokes them
		// or not: only the invoked ones count.
		invoked := map[string]bool{}
		var visit func(v any) bool
		visit = func(v any) bool {
			switch t := v.(type) {
			case map[string]any:
				switch t["handler"] {
				case "reverse_proxy":
					return true
				case "invoke":
					if n, ok := t["name"].(string); ok {
						invoked[n] = true
					}
				}
				for _, c := range t {
					if visit(c) {
						return true
					}
				}
			case []any:
				for _, c := range t {
					if visit(c) {
						return true
					}
				}
			}
			return false
		}
		for _, raw := range []json.RawMessage{srv.Routes, srv.Errors} {
			var v any
			if len(raw) > 0 && json.Unmarshal(raw, &v) == nil && visit(v) {
				return true
			}
		}
		done := map[string]bool{}
		for {
			var next string
			for n := range invoked {
				if !done[n] {
					next = n
					break
				}
			}
			if next == "" {
				break
			}
			done[next] = true
			var v any
			if raw, ok := srv.NamedRoutes[next]; ok && json.Unmarshal(raw, &v) == nil && visit(v) {
				return true
			}
		}
	}
	return false
}

// blockFromSites: the block runs schild when it serves something and every
// route of it (handle_errors aside) does, at the top or in every branch
// that reaches a backend (SiteRoute.Guarded); it proxies when one of its routes
// reaches a backend without schild. `schild off` holds for every route of the block.
func blockFromSites(scs []site_routes.SiteRoute) websites.Block {
	b := websites.Block{}
	routes := 0
	schild := true
	for _, sc := range scs {
		b.Proxies = b.Proxies || len(sc.Backends) > 0
		if sc.Errors {
			continue
		}
		routes++
		b.Off = b.Off || sc.Off
		schild = schild && (sc.Schild || sc.Guarded)
	}
	b.Schild = routes > 0 && schild
	return b
}

// nameOfBlock is the name in `schild { name ... }`, "" without one. A site block is one
// website: every schild handler in it has the same name, so an answer of handle_errors
// counts for the same website as the request.
func nameOfBlock(routes []site_routes.SiteRoute) (string, error) {
	var names []string
	for _, r := range routes {
		for _, name := range r.Names {
			if !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	switch {
	case len(names) == 0:
		return "", nil
	case len(names) == 1:
		return names[0], nil
	case slices.Contains(names, ""):
		return "", errors.New("one `schild` has a name and another has none: a site block is one website, write the name in each of them")
	}
	return "", fmt.Errorf("it has the names %s: a site block is one website", strings.Join(names, " and "))
}

// labelOfBlock is the label of the schild handlers of a site block, "" without one. It can
// stand in one of several handlers alone: unlike the name, it decides nothing.
func labelOfBlock(routes []site_routes.SiteRoute) (string, error) {
	label := ""
	for _, r := range routes {
		for _, l := range r.Labels {
			if label != "" && l != label {
				return "", fmt.Errorf("it has the labels %q and %q: a site block is one website", label, l)
			}
			label = l
		}
	}
	return label, nil
}

// routesOfBlock is the fallback: the routes of the whole config that serve
// one of the block's hosts (normalised, so every textual form of an IPv6
// literal or a host in upper case matches).
func routesOfBlock(keys []string, chk CaddyfileCheck) []site_routes.SiteRoute {
	want := map[string]bool{}
	hostless := false
	for _, k := range keys {
		h, err := websites.ParseAddress(k)
		if err != nil {
			continue
		}
		if h.ID() == websites.AnyID {
			hostless = true
			continue
		}
		want[h.Key] = true
	}
	var scs []site_routes.SiteRoute
	for _, sc := range chk.Sites {
		if sc.Errors {
			continue
		}
		match := hostless && len(sc.Hosts) == 0
		for _, sh := range sc.Hosts {
			if h, err := websites.ParseAddress(site_routes.AddressOfHost(sh)); err == nil && want[h.Key] {
				match = true
			}
		}
		if match {
			scs = append(scs, sc)
		}
	}
	return scs
}
