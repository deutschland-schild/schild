package caddymod

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/deutschland-schild/schild/contract/websites"
)

// RoutesServing returns everything in an adapted config that can decide a
// request for a name one of patterns matches: per server the routes whose
// host matchers overlap a pattern, in their order, the routes of its
// handle_errors likewise, its named routes, and its settings: the TLS
// connection policies and the automatic HTTPS of these names, and every
// other key of the server but its logs. From the tls app come the automation
// policies of these names and every other key but the loaded certificates.
// anyName: every name counts (the website has the block without a host).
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
			TLS map[string]json.RawMessage `json:"tls"`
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
		// request. The address of the client decides the ways into a lock,
		// and a TLS policy can ask for a client certificate before it. So
		// every key of the server counts, also one a later Caddy adds. The
		// logs decide nothing, and the keys above are compared already.
		var all map[string]json.RawMessage
		_ = json.Unmarshal(raw, &all)
		// Without TLS policies Caddy uses one empty policy, and the
		// adapter writes that one out as soon as a website has a policy.
		if _, ok := all["tls_connection_policies"]; !ok && all != nil {
			all["tls_connection_policies"] = json.RawMessage(`[{}]`)
		}
		keys := make([]string, 0, len(all))
		for k := range all {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := all[k]
			switch k {
			case "listen", "routes", "errors", "named_routes", "logs":
				continue
			case "tls_connection_policies":
				v = policiesServing(v, []string{"match", "sni"}, patterns, anyName)
			case "automatic_https":
				v = automaticHTTPSServing(v, patterns, anyName)
			}
			canon, err := canonicalJSON(v)
			if err != nil {
				return nil, err
			}
			own = append(own, key+"\x00server\x00"+k+"\x00"+canon)
		}
		out = append(out, own...)
	}
	// The servers in a fixed order; what belongs to one server keeps its
	// order.
	sort.SliceStable(out, func(i, j int) bool { return serverOf(out[i]) < serverOf(out[j]) })
	// The tls app: who issues the certificate of a name, and on-demand TLS.
	// The loaded certificates do not count: a website with a certificate of
	// its own adds one.
	keys := make([]string, 0, len(c.Apps.TLS))
	for k := range c.Apps.TLS {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := c.Apps.TLS[k]
		switch k {
		case "certificates":
			continue
		case "automation":
			var auto map[string]json.RawMessage
			if json.Unmarshal(v, &auto) == nil {
				if p, ok := auto["policies"]; ok {
					auto["policies"] = policiesServing(p, []string{"subjects"}, patterns, anyName)
				}
				v, _ = json.Marshal(auto)
			}
		}
		canon, err := canonicalJSON(v)
		if err != nil {
			return nil, err
		}
		out = append(out, "\x00tls\x00"+k+"\x00"+canon)
	}
	return out, nil
}

// policiesServing returns the elements of a list of policies that may apply
// to a name one of patterns matches, in their order: those whose list of
// names at path has a name that overlaps a pattern, cut down to these names,
// and those without such a list. The adapter puts websites with the same
// settings into one policy, so a new website must not change the policy of
// another. What is no list of objects stays as it is.
func policiesServing(raw json.RawMessage, path []string, patterns []string, anyName bool) json.RawMessage {
	var list []any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if anyName || dec.Decode(&list) != nil {
		return raw
	}
	kept := []any{}
	for _, p := range list {
		// The object that holds the list of names, and the list.
		holder, _ := p.(map[string]any)
		for _, k := range path[:len(path)-1] {
			if holder == nil {
				break
			}
			holder, _ = holder[k].(map[string]any)
		}
		last := path[len(path)-1]
		var names []any
		if holder != nil {
			names, _ = holder[last].([]any)
		}
		if len(names) == 0 {
			kept = append(kept, p) // for every name, or not to be read
			continue
		}
		own := []any{}
		for _, n := range names {
			if h, ok := n.(string); !ok || namesOverlap([]string{h}, patterns) {
				own = append(own, n)
			}
		}
		if len(own) == 0 {
			continue
		}
		holder[last] = own
		kept = append(kept, p)
	}
	out, _ := json.Marshal(kept)
	return out
}

// automaticHTTPSServing is the automatic HTTPS of a server with its lists
// of skipped names cut down to the names that overlap a pattern.
func automaticHTTPSServing(raw json.RawMessage, patterns []string, anyName bool) json.RawMessage {
	var obj map[string]json.RawMessage
	if anyName || json.Unmarshal(raw, &obj) != nil {
		return raw
	}
	for _, k := range []string{"skip", "skip_certificates"} {
		var names []string
		if v, ok := obj[k]; !ok || json.Unmarshal(v, &names) != nil {
			continue
		}
		kept := []string{}
		for _, n := range names {
			if namesOverlap([]string{n}, patterns) {
				kept = append(kept, n)
			}
		}
		obj[k], _ = json.Marshal(kept)
	}
	out, _ := json.Marshal(obj)
	return out
}

// namesOverlap reports whether a host of a matcher, a TLS policy or a list
// of names may stand for a name one of patterns matches. It says yes when
// it cannot say no: a name it cannot read, a placeholder, a name that ends
// in a dot (Caddy keeps the dot, the websites drop it).
func namesOverlap(names, patterns []string) bool {
	for _, h := range names {
		p, err := websites.ParseAddress(matcherHost(h))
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
		if namesOverlap(hosts, patterns) {
			return true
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
	// Numbers stay as written: a float64 gives two large integers one form.
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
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

// canonicalJSON is a value as JSON with sorted keys and its numbers as
// written.
func canonicalJSON(raw json.RawMessage) (string, error) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return "", fmt.Errorf("caddyfile: adapted config: %w", err)
	}
	b, err := json.Marshal(v)
	return string(b), err
}

// WebsitesServing returns the websites with a host that overlaps a pattern,
// in their order, each with its hosts. A name that two wildcard hosts match
// equally well belongs to the earlier website, and the order of the websites
// is the order of their first blocks: a new first block that shares no name
// with a locked website can still move another website in front of it.
func WebsitesServing(ws []websites.Website, patterns []string, anyName bool) []string {
	var out []string
	for _, w := range ws {
		if anyName || namesOverlap(w.Hosts, patterns) {
			out = append(out, w.ID+"\x00"+strings.Join(w.Hosts, " "))
		}
	}
	return out
}
