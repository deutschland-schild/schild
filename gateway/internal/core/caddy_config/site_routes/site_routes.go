// Package site_routes reads off an adapted config of Caddy what each site block serves: which
// backends its requests reach, and whether schild stands in front of them.
//
// It reads the JSON, never the text of a Caddyfile, so imports, snippets and named routes
// count as Caddy sees them. When unsure it says that a backend is reached without schild. It
// judges nothing: the rule that refuses such a config lies in feature/hot_path.
package site_routes

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// SiteRoute is one site block (one top-level route of one server).
type SiteRoute struct {
	Server string   `json:"server"`
	Hosts  []string `json:"hosts"`
	// Schild: the site uses the schild directive in front of everything it
	// serves.
	Schild bool `json:"schild"`
	// Listed: every host is in ingress.unprotected_sites.
	Listed bool `json:"listed,omitempty"`
	// Backends are reverse_proxy / php_fastcgi handlers reached without
	// schild; Files is true when file_server is reached without schild.
	Backends []string `json:"backends,omitempty"`
	Files    bool     `json:"files,omitempty"`
	// Errors: the entry is a handle_errors route of the server.
	Errors bool `json:"errors,omitempty"`
	// Guarded: schild runs in the site and no backend is reached without
	// it, also when schild is not at the top but in every branch (each
	// handle / handle_path that reaches a backend runs schild first). The
	// check accepts such a site, so the website derivation counts it
	// as running schild.
	Guarded bool `json:"-"`
	// PluginConfig: a schild handler of the site carries the option `config`, which is for
	// a Caddy built with gateway/caddyplugin.
	PluginConfig bool `json:"-"`
	// Reason explains a refusal that is not obvious from Backends.
	Reason string `json:"reason,omitempty"`
}

// Name is the site's display name.
func (s SiteRoute) Name() string {
	if len(s.Hosts) == 0 {
		return "every host on server " + s.Server
	}
	return strings.Join(s.Hosts, ", ")
}

// Read returns the sites of an adapted config, the servers in the order of their names. A
// handle_errors route is among them when it reaches a backend without schild, or with
// PluginConfig. unprotected is ingress.unprotected_sites (SiteRoute.Listed).
func Read(cfgJSON []byte, unprotected []string) ([]SiteRoute, error) {
	var c jsonConfig
	if err := json.Unmarshal(cfgJSON, &c); err != nil {
		return nil, fmt.Errorf("caddyfile: adapted config: %w", err)
	}
	found := []SiteRoute{}
	if c.Apps.HTTP == nil {
		return found, nil
	}
	names := make([]string, 0, len(c.Apps.HTTP.Servers))
	for n := range c.Apps.HTTP.Servers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		found = append(found, sitesOfServer(name, c.Apps.HTTP.Servers[name])...)
	}
	for i := range found {
		found[i].Listed = allListed(found[i].Hosts, unprotected)
	}
	return found, nil
}

// sitesOfServer are the site routes of a server in their order, then its error routes.
func sitesOfServer(name string, srv *jsonServer) []SiteRoute {
	var found []SiteRoute
	for _, r := range srv.Routes {
		w := &walker{named: srv.NamedRoutes}
		g := w.routes([]route{siteRoute(r)}, false)
		s := SiteRoute{Server: name, Hosts: routeHosts(r), Schild: w.schild && g && len(w.backends) == 0 && !w.files, Backends: w.backends, Files: w.files, PluginConfig: w.pluginConfig}
		s.Guarded = w.schild && len(w.backends) == 0
		if w.slashStar && !g {
			s.Reason = "`schild /*` does not count as unconditional: Caddy's path matcher /* does not match the request target * (OPTIONS *), so such a request skips schild; write `schild` without a matcher"
		}
		found = append(found, s)
	}
	if srv.Errors == nil {
		return found
	}
	// handle_errors belongs to the server (the listener), not to the
	// site block it is written in: Caddy picks the error route by its
	// own matchers for an error of any site on this server, also of a
	// site without schild (a file_server 404, basic_auth 401, error).
	// So an error route that reaches a backend counts as protected
	// only when schild runs inside it (ADR-0014 re-measurement,
	// finding 1), whatever site it is attached to.
	for _, r := range srv.Errors.Routes {
		w := &walker{named: srv.NamedRoutes}
		w.routes([]route{siteRoute(r)}, false)
		if len(w.backends) == 0 && !w.pluginConfig {
			continue
		}
		s := SiteRoute{Server: name, Hosts: routeHosts(r), Backends: w.backends, Errors: true, PluginConfig: w.pluginConfig}
		for i := range s.Backends {
			s.Backends[i] += " (handle_errors)"
		}
		s.Reason = "handle_errors belongs to the whole server and also handles errors of other sites on it (a missing file, basic_auth, error), so it must run schild itself"
		found = append(found, s)
	}
	return found
}

func allListed(hosts, unprotected []string) bool {
	for _, h := range hosts {
		if !HostListed(h, unprotected) {
			return false
		}
	}
	return len(hosts) > 0
}

type jsonConfig struct {
	Apps struct {
		HTTP *struct {
			Servers map[string]*jsonServer `json:"servers"`
		} `json:"http"`
	} `json:"apps"`
}

type jsonServer struct {
	Listen []string `json:"listen"`
	Routes []route  `json:"routes"`
	Errors *struct {
		Routes []route `json:"routes"`
	} `json:"errors"`
	NamedRoutes map[string]*route `json:"named_routes"`
}

type route struct {
	Group  string                       `json:"group"`
	Match  []map[string]json.RawMessage `json:"match"`
	Handle []json.RawMessage            `json:"handle"`
}

type handler struct {
	Handler string  `json:"handler"`
	Routes  []route `json:"routes"`
	Name    string  `json:"name"`
	// Config is the `config` option of the schild directive: for a Caddy
	// built with gateway/caddyplugin only, refused by the ingress check.
	Config    string `json:"config"`
	Upstreams []struct {
		Dial string `json:"dial"`
	} `json:"upstreams"`
	Dynamic   json.RawMessage `json:"dynamic_upstreams"`
	Transport *struct {
		Protocol string `json:"protocol"`
	} `json:"transport"`
}

// knownHandlers are the HTTP handlers compiled into schild. A handler outside
// this list is something the check does not understand; reached without
// schild it is refused (when unsure, refuse).
var knownHandlers = map[string]bool{
	"authentication": true, "copy_response": true, "copy_response_headers": true, "encode": true, "error": true,
	"file_server": true, "headers": true, "intercept": true, "invoke": true, "log_append": true, "map": true, "metrics": true, "push": true,
	"request_body": true, "reverse_proxy": true, "rewrite": true, "schild": true, "static_response": true, "subroute": true,
	"templates": true, "tracing": true, "vars": true, "waf": true,
	"schild_request_seen": true, // tells the connection limit of the request, and lets it pass
}

type walker struct {
	named map[string]*route
	depth int
	// out of the walk
	schild   bool
	backends []string
	files    bool
	// slashStar: schild only under the path matcher /*, which is not
	// unconditional (the request target * of OPTIONS * does not match).
	slashStar bool
	// pluginConfig: a schild handler carries the config option of the
	// Caddy plugin, which names the schild.yaml of a `schild run` process
	// instead of the one it loaded (SiteRoute.PluginConfig).
	pluginConfig bool
}

// routes walks rs in order and reports whether an unconditional schild
// handler guards everything after it at this level.
//
// Conservative by design: a route runs
// unconditionally only without matchers and as the first route of its group
// (handle blocks are mutually exclusive: a later handle without a matcher
// runs only when no earlier one matched). Route lists nested anywhere inside
// a handler (handle_response of intercept and reverse_proxy, the errors of a
// subroute) are walked too; they never guard what follows them.
func (w *walker) routes(rs []route, protected bool) bool {
	if w.depth > 32 {
		w.backends = append(w.backends, "routes nested too deep to check")
		return false
	}
	w.depth++
	defer func() { w.depth-- }()
	guards := false
	groups := map[string]bool{}
	for _, r := range rs {
		conditional := len(r.Match) > 0
		if r.Group != "" {
			if groups[r.Group] {
				conditional = true
			}
			groups[r.Group] = true
		}
		p := protected
		for _, raw := range r.Handle {
			var h handler
			if json.Unmarshal(raw, &h) != nil {
				if !p {
					w.backends = append(w.backends, "a handler the check cannot read")
				}
				continue
			}
			guarded := false
			if p, guarded = w.walkHandler(h, p, conditional, r.Match); guarded {
				protected, guards = true, true
			}
			w.walkNested(raw, h, p)
		}
	}
	return guards
}

// walkHandler checks one handler of a route and reports the resulting
// protection state p and whether the handler guards everything after it
// at this level (only an unconditional handler does).
func (w *walker) walkHandler(h handler, p, conditional bool, match []map[string]json.RawMessage) (bool, bool) {
	switch h.Handler {
	case "schild":
		w.schild = true
		if h.Config != "" {
			w.pluginConfig = true
		}
		if conditional && onlySlashStar(match) {
			w.slashStar = true
		}
		return true, !conditional
	case "reverse_proxy":
		if !p {
			w.backends = append(w.backends, describeBackend(h))
		}
	case "file_server":
		if !p {
			w.files = true
		}
	case "subroute":
		if w.routes(h.Routes, p) {
			return true, !conditional
		}
	case "invoke":
		// Caddy compiles the named route with the rest of this
		// chain as its next handler (invoke.go, route.Compile(next)),
		// so a named route whose schild guards it unconditionally
		// guards what follows the invoke as well.
		if nr := w.named[h.Name]; nr != nil {
			if w.routes([]route{*nr}, p) {
				return true, !conditional
			}
		} else if !p {
			w.backends = append(w.backends, "invoke of an unknown named route "+h.Name)
		}
	default:
		if !knownHandlers[h.Handler] && !p {
			w.backends = append(w.backends, "handler "+h.Handler+" (unknown to the check)")
		}
	}
	return p, false
}

// walkNested walks route lists elsewhere in the handler: handle_response of
// intercept and reverse_proxy, the errors of a subroute.
func (w *walker) walkNested(raw json.RawMessage, h handler, p bool) {
	for _, n := range nestedRoutes(raw, h.Handler == "subroute") {
		pp := p
		if n.errors {
			pp = false // errors of a subroute may come from before its schild
		}
		w.routes(n.routes, pp)
	}
}

// onlySlashStar reports whether the matcher sets are exactly one path
// matcher /*.
func onlySlashStar(sets []map[string]json.RawMessage) bool {
	if len(sets) != 1 || len(sets[0]) != 1 {
		return false
	}
	var paths []string
	return json.Unmarshal(sets[0]["path"], &paths) == nil && len(paths) == 1 && paths[0] == "/*"
}

type nestedList struct {
	routes []route
	errors bool
}

// nestedRoutes finds route lists anywhere inside a handler's JSON (any key
// "routes" whose value is a list of routes). skipTop skips the handler's own
// "routes" (a subroute's, walked by the caller).
func nestedRoutes(raw json.RawMessage, skipTop bool) []nestedList {
	var out []nestedList
	var visit func(v any, top, inErrors bool)
	visit = func(v any, top, inErrors bool) {
		switch t := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				c := t[k]
				if k == "routes" {
					if top && skipTop {
						continue
					}
					if b, err := json.Marshal(c); err == nil {
						var rs []route
						if json.Unmarshal(b, &rs) == nil && len(rs) > 0 {
							out = append(out, nestedList{routes: rs, errors: inErrors})
							continue
						}
					}
				}
				visit(c, false, inErrors || k == "errors")
			}
		case []any:
			for _, c := range t {
				visit(c, false, inErrors)
			}
		}
	}
	var v any
	if json.Unmarshal(raw, &v) == nil {
		visit(v, true, false)
	}
	return out
}

func describeBackend(h handler) string {
	kind := "reverse_proxy"
	if h.Transport != nil && h.Transport.Protocol == "fastcgi" {
		kind = "php_fastcgi"
	}
	var dials []string
	for _, u := range h.Upstreams {
		dials = append(dials, u.Dial)
	}
	switch {
	case len(dials) > 0:
		return kind + " " + strings.Join(dials, " ")
	case len(h.Dynamic) > 0:
		return kind + " (dynamic upstreams)"
	}
	return kind
}

// siteRoute drops the matcher of a top-level route: it selects the site
// (host, and a path for addresses like example.de/api), so within the site
// its handlers run unconditionally.
func siteRoute(r route) route {
	r.Match = nil
	return r
}

func routeHosts(r route) []string {
	var hosts []string
	for _, set := range r.Match {
		if raw, ok := set["host"]; ok {
			var hs []string
			if json.Unmarshal(raw, &hs) == nil {
				hosts = append(hosts, hs...)
			}
		}
	}
	return hosts
}

// HostListed reports whether host is in the unprotected list: an exact
// name, or "*.example.de" for one more label (and the literal wildcard).
func HostListed(host string, list []string) bool {
	host = strings.ToLower(host)
	for _, e := range list {
		e = strings.ToLower(e)
		if e == host {
			return true
		}
		if suffix, ok := strings.CutPrefix(e, "*"); ok && strings.HasPrefix(suffix, ".") && strings.HasSuffix(host, suffix) {
			label := strings.TrimSuffix(host, suffix)
			if label != "" && !strings.Contains(label, ".") {
				return true
			}
		}
	}
	return false
}

// AddressOfHost turns a host of a Caddy host matcher into an address that
// websites.ParseAddress reads: an IPv6 literal (written without brackets there) gets
// its brackets.
func AddressOfHost(h string) string {
	if a, err := netip.ParseAddr(h); err == nil && a.Is6() {
		return "[" + h + "]"
	}
	return h
}
