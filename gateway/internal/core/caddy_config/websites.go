package caddy_config

import (
	"encoding/json"
	"errors"
	"fmt"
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
// by the site block Caddy chose, never by a second reading of the Host. A
// handler with a name has it already. A top-level route of a server (or of its
// handle_errors) selects its site block by host matchers; website maps those
// hosts to the website id ("" for none or more than one, see
// websites.Set.RouteWebsite). A schild handler without a name reads the Host in
// a named route, which several site blocks can use, and in a site block without
// a host: a name of a locked website stays locked there too.
func BindWebsites(cfgJSON []byte, website func(hosts []string) string) ([]byte, error) {
	var m map[string]any
	if err := json.Unmarshal(cfgJSON, &m); err != nil {
		return nil, fmt.Errorf("caddyfile: adapted config: %w", err)
	}
	apps, _ := m["apps"].(map[string]any)
	httpApp, _ := apps["http"].(map[string]any)
	servers, _ := httpApp["servers"].(map[string]any)
	for _, v := range servers {
		srv, _ := v.(map[string]any)
		bindRoutes(srv["routes"], website)
		if e, ok := srv["errors"].(map[string]any); ok {
			bindRoutes(e["routes"], website)
		}
	}
	return json.Marshal(m)
}

func bindRoutes(v any, website func(hosts []string) string) {
	routes, _ := v.([]any)
	for _, x := range routes {
		r, _ := x.(map[string]any)
		var hosts []string
		sets, _ := r["match"].([]any)
		for _, set := range sets {
			ms, _ := set.(map[string]any)
			hs, _ := ms["host"].([]any)
			for _, h := range hs {
				if s, ok := h.(string); ok {
					hosts = append(hosts, s)
				}
			}
		}
		if id := website(hosts); id != "" {
			setWebsite(r["handle"], id)
		}
	}
}

// setWebsite sets the website of every schild handler in v that has none.
func setWebsite(v any, id string) {
	switch t := v.(type) {
	case map[string]any:
		if t["handler"] == "schild" && t["website"] == nil {
			t["website"] = id
		}
		for _, c := range t {
			setWebsite(c, id)
		}
	case []any:
		for _, c := range t {
			setWebsite(c, id)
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
