package caddymod

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/deutschland-schild/schild/contract/websites"
)

// RoutesServing returns everything in an adapted config that can decide a
// request for a name one of patterns matches: per server the routes whose
// host matchers overlap a pattern, in their order, the routes of its
// handle_errors likewise, and its named routes. anyName: every name counts
// (the website has the block without a host).
//
// Two configs that give the same list answer every such request the same
// way: a route that is not in the list matches none of the names, wherever
// it stands, and the routes in the list are the same and in the same order.
// So `schild ingress reload` compares the lists of a website with an access
// lock or a maintenance mode, and refuses a Caddyfile that changes them
// (D106). It refuses more than it must: a change in a block that only shares
// a name with the website is refused too.
//
// A pattern is a host as contract/websites normalises it, with "*" for one
// label. A route counts when the check cannot say that it does not: without
// a host matcher, with a host it cannot read, with a placeholder.
func RoutesServing(cfgJSON []byte, patterns []string, anyName bool) ([]string, error) {
	var c struct {
		Apps struct {
			HTTP struct {
				Servers map[string]json.RawMessage `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(cfgJSON, &c); err != nil {
		return nil, fmt.Errorf("caddyfile: adapted config: %w", err)
	}
	var out []string
	for _, raw := range c.Apps.HTTP.Servers {
		var srv struct {
			Listen []string          `json:"listen"`
			Routes []json.RawMessage `json:"routes"`
			Errors struct {
				Routes []json.RawMessage `json:"routes"`
			} `json:"errors"`
			NamedRoutes map[string]json.RawMessage `json:"named_routes"`
		}
		if err := json.Unmarshal(raw, &srv); err != nil {
			return nil, fmt.Errorf("caddyfile: adapted server: %w", err)
		}
		// A server is known by where it listens: its name is a number of
		// the adapter.
		listen := append([]string(nil), srv.Listen...)
		sort.Strings(listen)
		key := strings.Join(listen, ",")
		// One numbering of the route groups for the server: routes at its
		// top can share a group.
		groups := map[string]string{}
		var own []string
		for _, part := range []struct {
			kind   string
			routes []json.RawMessage
		}{{"route", srv.Routes}, {"error", srv.Errors.Routes}} {
			for _, r := range part.routes {
				if !anyName && !routeOverlaps(r, patterns) {
					continue
				}
				canon, err := canonicalRoute(r, groups)
				if err != nil {
					return nil, err
				}
				own = append(own, key+"\x00"+part.kind+"\x00"+canon)
			}
		}
		if len(own) == 0 {
			continue
		}
		// A route may invoke a named route: they count with it, by name.
		names := make([]string, 0, len(srv.NamedRoutes))
		for name := range srv.NamedRoutes {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			canon, err := canonicalRoute(srv.NamedRoutes[name], map[string]string{})
			if err != nil {
				return nil, err
			}
			own = append(own, key+"\x00named\x00"+name+"\x00"+canon)
		}
		// What the server does with a connection before a route sees the
		// request: the address of the client decides the ways into a lock.
		var all map[string]json.RawMessage
		_ = json.Unmarshal(raw, &all)
		for _, k := range []string{"client_ip_headers", "listener_wrappers", "trusted_proxies", "trusted_proxies_strict"} {
			if v, ok := all[k]; ok {
				own = append(own, key+"\x00server\x00"+k+"\x00"+string(v))
			}
		}
		out = append(out, own...)
	}
	// The servers in a fixed order; what belongs to one server keeps its
	// order.
	sort.SliceStable(out, func(i, j int) bool { return serverOf(out[i]) < serverOf(out[j]) })
	return out, nil
}

func serverOf(entry string) string { s, _, _ := strings.Cut(entry, "\x00"); return s }

// routeOverlaps reports whether a top-level route may match a request for a
// name one of patterns matches.
func routeOverlaps(raw json.RawMessage, patterns []string) bool {
	var r struct {
		Match []map[string]json.RawMessage `json:"match"`
	}
	if json.Unmarshal(raw, &r) != nil || len(r.Match) == 0 {
		return true
	}
	for _, set := range r.Match {
		hraw, ok := set["host"]
		if !ok {
			return true // this set matches every host
		}
		var hosts []string
		if json.Unmarshal(hraw, &hosts) != nil {
			return true
		}
		for _, h := range hosts {
			p, err := websites.ParseAddress(matcherHost(h))
			if err != nil || p.ID() == websites.AnyID || strings.ContainsAny(h, "{}") {
				return true
			}
			for _, q := range patterns {
				if hostsOverlap(p.Key, q) {
					return true
				}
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

// canonicalRoute is a route as JSON with sorted keys and with its route
// groups numbered in names: the adapter numbers the groups through the
// whole Caddyfile, so a new site block renames the groups of others. Only
// the group of a route is renamed, never a field "group" of a handler (the
// variable of `vars group ...`).
func canonicalRoute(raw json.RawMessage, names map[string]string) (string, error) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", fmt.Errorf("caddyfile: adapted route: %w", err)
	}
	var walk func(v any, route bool)
	walk = func(v any, route bool) {
		switch t := v.(type) {
		case map[string]any:
			if g, ok := t["group"].(string); ok && route {
				if _, seen := names[g]; !seen {
					names[g] = fmt.Sprintf("g%d", len(names))
				}
				t["group"] = names[g]
			}
			// The keys in a fixed order, so the groups get their numbers
			// in the same order in every config.
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				// The elements of a list "routes" are routes.
				if list, ok := t[k].([]any); ok && k == "routes" {
					for _, c := range list {
						walk(c, true)
					}
					continue
				}
				walk(t[k], false)
			}
		case []any:
			for _, c := range t {
				walk(c, false)
			}
		}
	}
	walk(v, true)
	b, err := json.Marshal(v)
	return string(b), err
}

// BlocksServing returns the site blocks that decide which website a name
// one of patterns matches belongs to, in the order of the Caddyfile: the
// blocks with an address that overlaps a pattern, with an address without a
// host, or with an address the check cannot read. A schild handler without
// a website of its own (in a route without a host matcher, in a named
// route) looks the Host up in the websites, and those come from the blocks
// and their order, which the routes do not show in full.
func BlocksServing(blocks []websites.Block, patterns []string, anyName bool) []string {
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
			out = append(out, fmt.Sprintf("%s\x00%v\x00%v", strings.ToLower(strings.Join(b.Addresses, " ")), b.Schild, b.Proxies))
		}
	}
	return out
}
