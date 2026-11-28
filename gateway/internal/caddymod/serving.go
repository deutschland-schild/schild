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
				Servers map[string]struct {
					Listen []string          `json:"listen"`
					Routes []json.RawMessage `json:"routes"`
					Errors struct {
						Routes []json.RawMessage `json:"routes"`
					} `json:"errors"`
					NamedRoutes map[string]json.RawMessage `json:"named_routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(cfgJSON, &c); err != nil {
		return nil, fmt.Errorf("caddyfile: adapted config: %w", err)
	}
	var out []string
	for _, srv := range c.Apps.HTTP.Servers {
		// A server is known by where it listens: its name is a number of
		// the adapter.
		listen := append([]string(nil), srv.Listen...)
		sort.Strings(listen)
		key := strings.Join(listen, ",")
		var own []string
		for kind, routes := range map[string][]json.RawMessage{"route": srv.Routes, "error": srv.Errors.Routes} {
			for _, raw := range routes {
				if !anyName && !routeOverlaps(raw, patterns) {
					continue
				}
				canon, err := canonicalRoute(raw)
				if err != nil {
					return nil, err
				}
				own = append(own, key+"\x00"+kind+"\x00"+canon)
			}
		}
		if len(own) == 0 {
			continue
		}
		// A route may invoke a named route: they count with it.
		for name, raw := range srv.NamedRoutes {
			canon, err := canonicalRoute(raw)
			if err != nil {
				return nil, err
			}
			own = append(own, key+"\x00named\x00"+name+"\x00"+canon)
		}
		// The order inside "route" and inside "error" is kept: the sort is
		// stable and compares the kind only.
		sort.SliceStable(own, func(i, j int) bool { return kindOf(own[i]) < kindOf(own[j]) })
		out = append(out, own...)
	}
	// The servers in a fixed order; the routes of one server keep theirs.
	sort.SliceStable(out, func(i, j int) bool { return serverOf(out[i]) < serverOf(out[j]) })
	return out, nil
}

func serverOf(entry string) string { s, _, _ := strings.Cut(entry, "\x00"); return s }

func kindOf(entry string) string {
	_, rest, _ := strings.Cut(entry, "\x00")
	k, rest, _ := strings.Cut(rest, "\x00")
	if k == "named" {
		// Named routes come from a map: by name.
		name, _, _ := strings.Cut(rest, "\x00")
		return k + "\x00" + name
	}
	return k
}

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
// groups numbered from the start: the adapter numbers the groups through
// the whole Caddyfile, so a new site block renames the groups of others.
func canonicalRoute(raw json.RawMessage) (string, error) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", fmt.Errorf("caddyfile: adapted route: %w", err)
	}
	names := map[string]string{}
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			if g, ok := t["group"].(string); ok {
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
				walk(t[k])
			}
		case []any:
			for _, c := range t {
				walk(c)
			}
		}
	}
	walk(v)
	b, err := json.Marshal(v)
	return string(b), err
}
