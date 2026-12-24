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
	"reflect"
	"slices"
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
	// Off: the site block says `schild off`, for all its requests. It holds for its
	// handle_errors too.
	Off bool `json:"off,omitempty"`
	// OffForAPart: a `schild off` that does not hold for the whole site block, because it
	// has a matcher, lies in another block or in handle_errors of a site that is not off.
	OffForAPart bool `json:"-"`
	// RunsSchild: a schild handler lies somewhere in the site.
	RunsSchild bool `json:"-"`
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
	// Names are those of `schild { name ... }` in the site and its handle_errors, each
	// once, "" for a schild handler without one. A handler in a named route belongs to no
	// site block and is not among them. An error route has none.
	Names []string `json:"-"`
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
// handle_errors route is among them when it reaches a backend without schild, with
// OffForAPart or with PluginConfig.
func Read(cfgJSON []byte) ([]SiteRoute, error) {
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
	return found, nil
}

// sitesOfServer are the site routes of a server in their order, then its error routes.
func sitesOfServer(name string, srv *jsonServer) []SiteRoute {
	var found []SiteRoute
	sites, inPart := srv.Routes, partsAroundBareRoutes(srv.Routes)
	for i, r := range sites {
		w := &walker{named: srv.NamedRoutes, inPart: inPart[i]}
		g := w.routes([]route{r.withoutMatcher()}, false)
		s := SiteRoute{Server: name, Hosts: r.hosts(), Schild: w.schild && g && len(w.backends) == 0 && !w.files, Backends: w.backends, Files: w.files, PluginConfig: w.pluginConfig,
			Off: w.off, OffForAPart: w.offForAPart, RunsSchild: w.schild, Names: w.names}
		s.Guarded = w.schild && len(w.backends) == 0
		if w.slashStar && !g {
			s.Reason = "`schild /*` does not count as unconditional: Caddy's path matcher /* does not match the request target * (OPTIONS *), so such a request skips schild; write `schild` without a matcher"
		}
		found = append(found, s)
	}
	oneBlockInAllItsRoutes(sites, found)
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
	inPart = partsAroundBareRoutes(srv.Errors.Routes)
	for i, r := range srv.Errors.Routes {
		w := &walker{named: srv.NamedRoutes, inPart: inPart[i]}
		w.routes([]route{r.withoutMatcher()}, false)
		off := r.ofSiteThatIsOff(sites, found)
		for j := range sites {
			if sameBlock(sites[j], r) {
				found[j].Names = withNames(found[j].Names, w.names)
			}
		}
		offForAPart := w.offForAPart || w.off && !off
		if len(w.backends) == 0 && !w.pluginConfig && !offForAPart {
			continue
		}
		s := SiteRoute{Server: name, Hosts: r.hosts(), Backends: w.backends, Errors: true, PluginConfig: w.pluginConfig,
			Off: off, OffForAPart: offForAPart, RunsSchild: w.schild}
		for i := range s.Backends {
			s.Backends[i] += " (handle_errors)"
		}
		s.Reason = "handle_errors belongs to the whole server and also handles errors of other sites on it (a missing file, basic_auth, error), so it must run schild itself"
		found = append(found, s)
	}
	return found
}

// partsAroundBareRoutes says for each route of a server in how many parts of its site block
// it lies: 1 for a bare one (oneBlockInAllItsRoutes) that not every request reaches, else 0.
// The matcher and the group of such a route belong to a directive, not to the site block.
func partsAroundBareRoutes(routes []route) []int {
	inPart := make([]int, len(routes))
	for i, conditional := range conditionalRoutes(routes) {
		if conditional && !routes[i].Terminal {
			inPart[i] = 1
		}
	}
	return inPart
}

// oneBlockInAllItsRoutes spreads `schild off` over the routes of one site block. Caddy's
// adapter puts each site block into one route that ends the request (terminal). Only a
// site block without a host that is alone on its server lies there as the routes of its
// directives, bare.
func oneBlockInAllItsRoutes(sites []route, found []SiteRoute) {
	off, runsSchild := false, false
	for i, r := range sites {
		if r.Terminal {
			continue
		}
		off = off || found[i].Off
		runsSchild = runsSchild || found[i].RunsSchild
	}
	for i, r := range sites {
		if !r.Terminal && off {
			found[i].Off, found[i].RunsSchild = true, runsSchild
		}
	}
}

// sameBlock reports whether an error route comes from the site block of site. Caddy's
// adapter gives it the matchers of the site block, or puts it bare on the server like the
// site block itself (oneBlockInAllItsRoutes).
func sameBlock(site, errors route) bool {
	return site.Terminal == errors.Terminal && (!errors.Terminal || reflect.DeepEqual(site.Match, errors.Match))
}

func withNames(names, more []string) []string {
	for _, name := range more {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// ofSiteThatIsOff reports whether an error route lies in a site block that says `schild
// off`. It may get errors of another
// site too, when its matchers cover the host of that one. That opens nothing: everyone
// reaches the same backend without schild through the site that is off.
func (errors route) ofSiteThatIsOff(sites []route, found []SiteRoute) bool {
	some := false
	for i, r := range sites {
		if !sameBlock(r, errors) {
			continue
		}
		if !found[i].Off {
			return false
		}
		some = true
	}
	return some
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
	Group    string                       `json:"group"`
	Match    []map[string]json.RawMessage `json:"match"`
	Handle   []json.RawMessage            `json:"handle"`
	Terminal bool                         `json:"terminal"`
}

type handler struct {
	Handler string  `json:"handler"`
	Routes  []route `json:"routes"`
	Name    string  `json:"name"`
	Website string  `json:"website"`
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
	"schild_off":          true, // `schild off`
	"schild_request_seen": true, // tells the connection limit of the request, and lets it pass
}

type walker struct {
	named map[string]*route
	depth int
	// inPart counts the parts of the site around the handler the walk is at that not every
	// request reaches.
	inPart int
	// out of the walk
	schild   bool
	backends []string
	files    bool
	// slashStar: schild only under the path matcher /*, which is not
	// unconditional (the request target * of OPTIONS * does not match).
	slashStar bool
	// names are SiteRoute.Names. inNamedRoute is set while the walk is in one.
	names        []string
	inNamedRoute bool
	// off and offForAPart are those of SiteRoute, as far as this route says.
	off, offForAPart bool
	// pluginConfig: a schild handler carries the config option of the
	// Caddy plugin, which names the schild.yaml of a `schild run` process
	// instead of the one it loaded (SiteRoute.PluginConfig).
	pluginConfig bool
}

// routes walks rs in order and reports whether an unconditional schild
// handler guards everything after it at this level.
//
// Route lists nested anywhere inside a handler (handle_response of intercept
// and reverse_proxy, the errors of a subroute) are walked too; they never
// guard what follows them.
func (w *walker) routes(rs []route, protected bool) bool {
	if w.depth > 32 {
		w.backends = append(w.backends, "routes nested too deep to check")
		return false
	}
	w.depth++
	defer func() { w.depth-- }()
	guards, isConditional := false, conditionalRoutes(rs)
	for i, r := range rs {
		conditional := isConditional[i]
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

// conditionalRoutes says for each route of a list whether not every request that reaches the
// list reaches the route. Conservative by design: a route runs unconditionally only without
// matchers and as the first route of its group (handle blocks are mutually exclusive: a later
// handle without a matcher runs only when no earlier one matched).
func conditionalRoutes(rs []route) []bool {
	conditional := make([]bool, len(rs))
	groups := map[string]bool{}
	for i, r := range rs {
		conditional[i] = len(r.Match) > 0
		if r.Group != "" {
			conditional[i] = conditional[i] || groups[r.Group]
			groups[r.Group] = true
		}
	}
	return conditional
}

// walkHandler checks one handler of a route and reports the resulting
// protection state p and whether the handler guards everything after it
// at this level (only an unconditional handler does).
func (w *walker) walkHandler(h handler, p, conditional bool, match []map[string]json.RawMessage) (bool, bool) {
	switch h.Handler {
	case "schild":
		w.schild = true
		if !w.inNamedRoute {
			w.names = withNames(w.names, []string{h.Website})
		}
		if h.Config != "" {
			w.pluginConfig = true
		}
		if conditional && onlySlashStar(match) {
			w.slashStar = true
		}
		return true, !conditional
	case "schild_off":
		if conditional || w.inPart > 0 {
			w.offForAPart = true
		} else {
			w.off = true
		}
	case "reverse_proxy":
		if !p {
			w.backends = append(w.backends, h.describeBackend())
		}
	case "file_server":
		if !p {
			w.files = true
		}
	case "subroute":
		if w.routesInPart(h.Routes, p, conditional) {
			return true, !conditional
		}
	case "invoke":
		// Caddy compiles the named route with the rest of this
		// chain as its next handler (invoke.go, route.Compile(next)),
		// so a named route whose schild guards it unconditionally
		// guards what follows the invoke as well.
		if nr := w.named[h.Name]; nr != nil {
			was := w.inNamedRoute
			w.inNamedRoute = true
			guards := w.routesInPart([]route{*nr}, p, conditional)
			w.inNamedRoute = was
			if guards {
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
		w.routesInPart(n.routes, pp, true)
	}
}

// routesInPart is routes for the routes inside a handler that runs for a part of the
// requests only (conditional).
func (w *walker) routesInPart(rs []route, protected, conditional bool) bool {
	if conditional {
		w.inPart++
		defer func() { w.inPart-- }()
	}
	return w.routes(rs, protected)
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

func (h handler) describeBackend() string {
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

// withoutMatcher drops the matcher of a top-level route: it selects the site
// (host, and a path for addresses like example.de/api), so within the site
// its handlers run unconditionally.
func (r route) withoutMatcher() route {
	r.Match = nil
	return r
}

func (r route) hosts() []string {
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

// AddressOfHost turns a host of a Caddy host matcher into an address that
// websites.ParseAddress reads: an IPv6 literal (written without brackets there) gets
// its brackets.
func AddressOfHost(h string) string {
	if a, err := netip.ParseAddr(h); err == nil && a.Is6() {
		return "[" + h + "]"
	}
	return h
}
