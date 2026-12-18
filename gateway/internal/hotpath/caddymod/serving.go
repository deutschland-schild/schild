package caddymod

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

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
	var c adaptedConfig
	if err := json.Unmarshal(cfgJSON, &c); err != nil {
		return nil, fmt.Errorf("caddyfile: adapted config: %w", err)
	}
	tags := certificateTags(c.Apps.TLS["certificates"])
	serving := servingContext{patterns: patterns, anyName: anyName}
	var out []string
	// In the order of their names: two servers with the same addresses keep
	// one order.
	for _, name := range sortedKeys(c.Apps.HTTP.Servers) {
		own, err := serving.serverEntries(c.Apps.HTTP.Servers[name], tags)
		if err != nil {
			return nil, err
		}
		out = append(out, own...)
	}
	// The servers in a fixed order; what belongs to one server keeps its
	// order.
	sort.SliceStable(out, func(i, j int) bool { return serverOf(out[i]) < serverOf(out[j]) })
	// The tls app: who issues the certificate of a name, and on-demand TLS.
	tlsEntries, err := serving.tlsEntries(c.Apps.TLS)
	if err != nil {
		return nil, err
	}
	out = append(out, tlsEntries...)
	// Everything else in the config but the logging: the HTTP port (a
	// server that listens on it alone speaks no TLS), the CA of the pki app
	// (a client certificate can be checked against it), an app of a module.
	rest, err := configRemainder(cfgJSON)
	if err != nil {
		return nil, err
	}
	out = append(out, rest...)
	return out, nil
}

// adaptedConfig is the part of an adapted config that RoutesServing reads:
// its servers, its tls app and its other apps.
type adaptedConfig struct {
	Apps struct {
		HTTP struct {
			Servers map[string]json.RawMessage `json:"servers"`
		} `json:"http"`
		TLS map[string]json.RawMessage `json:"tls"`
	} `json:"apps"`
}

// adaptedServer is the part of a server that RoutesServing reads for its
// routes.
type adaptedServer struct {
	Listen []string          `json:"listen"`
	Routes []json.RawMessage `json:"routes"`
	Errors struct {
		Routes []json.RawMessage `json:"routes"`
	} `json:"errors"`
	NamedRoutes map[string]json.RawMessage `json:"named_routes"`
}

// servingContext holds what every helper of RoutesServing filters by.
type servingContext struct {
	patterns []string
	anyName  bool
}

// serverEntries returns the entries of one server: its routes that may match
// a pattern, its named routes that they invoke, and, when a route of the
// Caddyfile is among them, its settings and whether it speaks TLS.
func (sc servingContext) serverEntries(raw json.RawMessage, tags map[string]string) ([]string, error) {
	var srv adaptedServer
	if err := json.Unmarshal(raw, &srv); err != nil {
		return nil, fmt.Errorf("caddyfile: adapted server: %w", err)
	}
	// A server is known by where it listens: its name is a number of
	// the adapter.
	key := serverKey(srv.Listen)
	// One numbering of the route groups for the server: routes at its
	// top can share a group.
	groups := map[string]string{}
	own, user, err := sc.routeEntries(key, srv, groups)
	if err != nil {
		return nil, err
	}
	if len(own) == 0 {
		return nil, nil
	}
	// A route may invoke a named route: those count with it, by name,
	// and the ones they invoke.
	named, err := namedRouteEntries(key, own, srv.NamedRoutes)
	if err != nil {
		return nil, err
	}
	own = append(own, named...)
	// What the server does with a connection before a route sees the
	// request. The address of the client decides the ways into a lock,
	// and a TLS policy can ask for a client certificate before it. So
	// every key of the server counts, also one a later Caddy adds. The
	// logs decide nothing, and the keys above are compared already.
	//
	// A server without a route of the Caddyfile for these names
	// answers them with nothing, or with the redirect to HTTPS: its
	// settings do not count. schild writes the server of the redirects
	// out without the options of `servers`, and the first http://
	// block makes it a server of the adapter, with them.
	if !user {
		return own, nil
	}
	settings, err := sc.serverSettingsEntries(raw, key, tags)
	if err != nil {
		return nil, err
	}
	return append(own, settings...), nil
}

// serverKey is the key of a server: where it listens, in a fixed order.
func serverKey(listen []string) string {
	sorted := append([]string(nil), listen...)
	sort.Strings(sorted)
	return strings.Join(sorted, ",")
}

// routeEntries returns the entries of the server's routes and error routes
// that may match a pattern, and whether a route of the Caddyfile is among
// them, not only the routes schild puts in front of every server.
func (sc servingContext) routeEntries(key string, srv adaptedServer, groups map[string]string) ([]string, bool, error) {
	var own []string
	user := false
	for _, part := range []struct {
		kind   string
		routes []json.RawMessage
	}{{"route", srv.Routes}, {"error", srv.Errors.Routes}} {
		for _, r := range part.routes {
			if !sc.anyName && !routeOverlaps(r, sc.patterns) {
				continue
			}
			canon, err := canonicalRoute(r, groups)
			if err != nil {
				return nil, false, err
			}
			own = append(own, key+"\x00"+part.kind+"\x00"+canon)
			user = user || !ownRoute(canon)
		}
	}
	return own, user, nil
}

// namedRouteEntries returns the entries of the named routes that the routes
// in own invoke, and of those that these invoke, by name.
func namedRouteEntries(key string, own []string, named map[string]json.RawMessage) ([]string, error) {
	// A route may invoke a named route: those count with it, by name,
	// and the ones they invoke.
	names := invoked(own, named)
	var out []string
	for _, name := range names {
		canon, err := canonicalRoute(named[name], map[string]string{})
		if err != nil {
			return nil, err
		}
		out = append(out, key+"\x00named\x00"+name+"\x00"+canon)
	}
	return out, nil
}

// serverSettingsEntries returns the entries of the server's settings that
// decide a request before a route sees it, but its logs, and whether the
// server speaks TLS.
func (sc servingContext) serverSettingsEntries(raw json.RawMessage, key string, tags map[string]string) ([]string, error) {
	var all map[string]json.RawMessage
	if err := json.Unmarshal(raw, &all); err != nil || all == nil {
		return nil, fmt.Errorf("caddyfile: adapted server: no object")
	}
	// Whether the server speaks TLS at all is compared below.
	tlsOn := serverTLS(all)
	// A server that speaks TLS without a policy uses one empty policy,
	// and the adapter writes that one out as soon as a website has a
	// policy.
	if _, ok := all["tls_connection_policies"]; !ok {
		all["tls_connection_policies"] = json.RawMessage(`[{}]`)
	}
	var own []string
	for _, k := range sortedKeys(all) {
		v := all[k]
		switch k {
		case "listen", "routes", "errors", "named_routes", "logs":
			continue
		case "tls_connection_policies":
			v = policiesServing(untagged(v, tags), []string{"match", "sni"}, sc.patterns, sc.anyName)
		case "automatic_https":
			if v = automaticHTTPSServing(v, sc.patterns, sc.anyName); string(v) == "{}" {
				continue
			}
		}
		canon, err := canonicalJSON(v)
		if err != nil {
			return nil, err
		}
		own = append(own, key+"\x00server\x00"+k+"\x00"+canon)
	}
	// Caddy decides from all the websites of a server whether it speaks
	// TLS.
	own = append(own, key+"\x00server\x00\x00tls\x00"+tlsOn)
	return own, nil
}

// tlsEntries returns the entries of the tls app: who issues the certificate
// of a name, and on-demand TLS.
func (sc servingContext) tlsEntries(tlsApp map[string]json.RawMessage) ([]string, error) {
	var out []string
	for _, k := range sortedKeys(tlsApp) {
		v := tlsApp[k]
		switch k {
		case "certificates":
			// The files have a tag and count with the policy that selects
			// them. A folder, a PEM text or the storage has none, so these
			// count in full, and of the names to automate those of the
			// website.
			certs, ok := certificatesServing(v, sc.patterns, sc.anyName)
			if !ok {
				continue
			}
			v = certs
		case "automation":
			// The policies with empty names at the end are dropped, and
			// those without a name of the website too.
			if auto, ok := automationServing(v, sc.patterns, sc.anyName); ok {
				v = auto
			} else {
				continue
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

// certificatesServing is the certificates of the tls app without the files
// that have a tag and without the names to automate that no pattern matches.
// It reports false when nothing of them is left.
func certificatesServing(raw json.RawMessage, patterns []string, anyName bool) (json.RawMessage, bool) {
	var certs map[string]json.RawMessage
	if json.Unmarshal(raw, &certs) != nil {
		return raw, true
	}
	delete(certs, "load_files")
	if a, ok := certs["automate"]; ok {
		var names []string
		if json.Unmarshal(a, &names) == nil && !anyName {
			kept := []string{}
			for _, n := range names {
				if namesOverlap([]string{n}, patterns) {
					kept = append(kept, n)
				}
			}
			if certs["automate"], _ = json.Marshal(kept); len(kept) == 0 {
				delete(certs, "automate")
			}
		}
	}
	if len(certs) == 0 {
		return nil, false
	}
	out, _ := json.Marshal(certs)
	return out, true
}

// automationServing is the automation of the tls app with the policies cut
// down to the names of the patterns and the ones without a name at the end
// dropped. It reports false when nothing of them is left.
func automationServing(raw json.RawMessage, patterns []string, anyName bool) (json.RawMessage, bool) {
	var auto map[string]json.RawMessage
	if json.Unmarshal(raw, &auto) != nil {
		return raw, true
	}
	if p, ok := auto["policies"]; ok {
		if p = withoutEmptyTail(policiesServing(p, []string{"subjects"}, patterns, anyName)); string(p) == "[]" {
			delete(auto, "policies")
		} else {
			auto["policies"] = p
		}
	}
	if len(auto) == 0 {
		return nil, false
	}
	out, _ := json.Marshal(auto)
	return out, true
}

// configRemainder returns the entries of everything else in the config but
// the logging: the HTTP port (a server that listens on it alone speaks no
// TLS), the CA of the pki app (a client certificate can be checked against
// it), an app of a module.
func configRemainder(cfgJSON []byte) ([]string, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(cfgJSON, &top); err != nil {
		return nil, fmt.Errorf("caddyfile: adapted config: %w", err)
	}
	var apps, httpApp map[string]json.RawMessage
	_ = json.Unmarshal(top["apps"], &apps)
	_ = json.Unmarshal(apps["http"], &httpApp)
	var out []string
	for _, part := range []struct {
		name string
		m    map[string]json.RawMessage
		skip []string
	}{{"config", top, []string{"apps", "logging"}}, {"apps", apps, []string{"http", "tls"}}, {"http", httpApp, []string{"servers"}}} {
		for _, k := range sortedKeys(part.m) {
			if slices.Contains(part.skip, k) {
				continue
			}
			canon, err := canonicalJSON(part.m[k])
			if err != nil {
				return nil, err
			}
			out = append(out, "\x00"+part.name+"\x00"+k+"\x00"+canon)
		}
	}
	return out, nil
}

// sortedKeys returns the keys of a map in their order.
func sortedKeys(m map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

var invokeName = regexp.MustCompile(`"handler":"invoke","name":("(?:[^"\\]|\\.)*")`)

// invoked returns the names of the named routes that the canonical routes
// in entries invoke, and those that these invoke, sorted. One name with a
// placeholder, or a route that cannot be read, and every named route counts.
func invoked(entries []string, named map[string]json.RawMessage) []string {
	all := make([]string, 0, len(named))
	for name := range named {
		all = append(all, name)
	}
	sort.Strings(all)
	seen := map[string]bool{}
	todo := entries
	for len(todo) > 0 {
		text := todo[0]
		todo = todo[1:]
		// Keys are sorted in a canonical route, so "handler" stands right
		// before "name" in an invoke handler. Any other invoke counts all.
		if strings.Count(text, `"handler":"invoke"`) != len(invokeName.FindAllString(text, -1)) {
			return all
		}
		for _, m := range invokeName.FindAllStringSubmatch(text, -1) {
			var name string
			if json.Unmarshal([]byte(m[1]), &name) != nil || strings.ContainsAny(name, "{}") {
				return all
			}
			if seen[name] {
				continue
			}
			seen[name] = true
			if raw, ok := named[name]; ok {
				canon, err := canonicalRoute(raw, map[string]string{})
				if err != nil {
					return all
				}
				todo = append(todo, canon)
			}
		}
	}
	var out []string
	for _, name := range all {
		if seen[name] {
			out = append(out, name)
		}
	}
	return out
}

// ownRoute reports whether a canonical route is one schild puts in front of
// every server: it matches every request and lets it pass.
func ownRoute(canon string) bool {
	return slices.Contains(ownRoutes(), canon)
}

var ownRoutes = sync.OnceValue(func() []string {
	var out []string
	for _, r := range []map[string]any{serverHeadersRoute(), {"handle": []any{map[string]any{"handler": requestSeenName}}}} {
		raw, _ := json.Marshal(r)
		canon, _ := canonicalRoute(raw, map[string]string{})
		out = append(out, canon)
	}
	return out
})

// certificateTags maps the tag of a loaded certificate to its files. The
// adapter numbers the tags through the Caddyfile, so a website with a
// certificate of its own renames the tags of the websites after it.
func certificateTags(raw json.RawMessage) map[string]string {
	var certs struct {
		LoadFiles []struct {
			Certificate string   `json:"certificate"`
			Key         string   `json:"key"`
			Tags        []string `json:"tags"`
		} `json:"load_files"`
	}
	_ = json.Unmarshal(raw, &certs)
	out := map[string]string{}
	for _, f := range certs.LoadFiles {
		for _, t := range f.Tags {
			if _, twice := out[t]; twice {
				out[t] = "" // not to be told apart: the tag stays
				continue
			}
			out[t] = "file\x00" + f.Certificate + "\x00" + f.Key
		}
	}
	return out
}

// untagged is a list of TLS connection policies with the tags of the
// certificates they select replaced by the files.
func untagged(raw json.RawMessage, tags map[string]string) json.RawMessage {
	var list []any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if len(tags) == 0 || dec.Decode(&list) != nil {
		return raw
	}
	for _, p := range list {
		policy, _ := p.(map[string]any)
		sel, _ := policy["certificate_selection"].(map[string]any)
		anyTag, _ := sel["any_tag"].([]any)
		for i, t := range anyTag {
			if name, ok := t.(string); ok && tags[name] != "" {
				anyTag[i] = tags[name]
			}
		}
	}
	out, _ := json.Marshal(list)
	return out
}

// withoutEmptyTail drops the automation policies at the end of a list that
// hold names and nothing else. The adapter writes one for the websites
// without TLS settings as soon as another website has an issuer of its own.
// Such a policy only keeps its names from a later policy, and at the end
// none follows.
func withoutEmptyTail(raw json.RawMessage) json.RawMessage {
	var list []map[string]json.RawMessage
	if json.Unmarshal(raw, &list) != nil {
		return raw
	}
	for len(list) > 0 {
		last := list[len(list)-1]
		// Without a name in the list it is a policy for every name.
		var names []string
		if len(last) != 1 || json.Unmarshal(last["subjects"], &names) != nil || len(names) == 0 {
			break
		}
		list = list[:len(list)-1]
	}
	if len(list) == 0 {
		return json.RawMessage("[]")
	}
	out, _ := json.Marshal(list)
	return out
}

// serverTLS says whether a server speaks TLS, which Caddy decides from all
// its websites: it does with a TLS policy or, with automatic HTTPS, with a
// host at the top of its routes that is not skipped. Caddy takes a host as
// written, but for a placeholder: with one, the value is the list of the
// hosts, so that any change of them counts.
//
// Caddy also asks that the Host is the SNI as soon as one policy of the
// server wants a client certificate. That is not compared: the policy of a
// locked website stays, and with it the rule. The first such policy of
// another website makes the server stricter for a website without one, and
// the last one that goes puts it back.
func serverTLS(all map[string]json.RawMessage) string {
	var srv struct {
		Routes []struct {
			Match []struct {
				Host []string `json:"host"`
			} `json:"match"`
		} `json:"routes"`
		Policies []json.RawMessage `json:"tls_connection_policies"`
		Auto     struct {
			Disable bool     `json:"disable"`
			Skip    []string `json:"skip"`
		} `json:"automatic_https"`
	}
	for _, f := range []struct {
		key  string
		into any
	}{{"routes", &srv.Routes}, {"tls_connection_policies", &srv.Policies}, {"automatic_https", &srv.Auto}} {
		if v, ok := all[f.key]; ok {
			if err := json.Unmarshal(v, f.into); err != nil {
				// A form the check does not know: any change counts.
				return "unknown " + f.key + " " + string(v)
			}
		}
	}
	if len(srv.Policies) > 0 {
		return "on"
	}
	if srv.Auto.Disable {
		return "off"
	}
	var hosts []string
	unclear := false
	for _, r := range srv.Routes {
		for _, m := range r.Match {
			for _, h := range m.Host {
				if slices.Contains(srv.Auto.Skip, h) {
					continue
				}
				hosts = append(hosts, h)
				unclear = unclear || strings.ContainsAny(h, "{}")
			}
		}
	}
	switch {
	case unclear:
		sort.Strings(hosts)
		return "hosts " + strings.Join(hosts, " ")
	case len(hosts) > 0:
		return "on"
	}
	return "off"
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
		if len(kept) == 0 {
			delete(obj, k) // as without the list
			continue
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
