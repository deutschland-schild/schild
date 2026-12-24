package caddy_config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/deutschland-schild/schild/contract/ingress"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
)

// Directive check on the adapted Caddy JSON config: every site block that
// reaches a backend must do so behind schild (unless listed as unprotected),
// and no request rewrite may run before the first schild handler
// (contract/ingress, rule rewrite_before_schild).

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
	caddymodule.RequestSeenHandler: true, // tells the connection limit of the request, and lets it pass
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
	// instead of the one it loaded (see checkServer).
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

// CheckConfig checks an adapted Caddy JSON config: every site block that
// reaches a backend (reverse_proxy, php_fastcgi, also inside handle_errors)
// must do so behind the schild handler, unless all its hosts are in
// unprotected; file_server without schild is a warning. No request rewrite
// may run before the schild handler that first inspects the request
// (contract/ingress, rule rewrite_before_schild, ADR-0014 amendment), in listed
// sites too. The check reads the
// adapted JSON, never the Caddyfile text, so imports, snippets and named
// routes count as Caddy sees them.
func CheckConfig(cfgJSON []byte, unprotected []string) (CaddyfileCheck, error) {
	var c jsonConfig
	if err := json.Unmarshal(cfgJSON, &c); err != nil {
		return CaddyfileCheck{}, fmt.Errorf("caddyfile: adapted config: %w", err)
	}
	out := CaddyfileCheck{Sites: []SiteCheck{}}
	if c.Apps.HTTP == nil || len(c.Apps.HTTP.Servers) == 0 {
		out.Errors = append(out.Errors, "the Caddyfile defines no site")
		return out, nil
	}
	names := make([]string, 0, len(c.Apps.HTTP.Servers))
	for n := range c.Apps.HTTP.Servers {
		names = append(names, n)
	}
	sort.Strings(names)
	used := map[string]bool{}
	for _, name := range names {
		checkServer(&out, name, c.Apps.HTTP.Servers[name], unprotected, used)
	}
	warnUnusedUnprotected(&out, unprotected, used)
	found, err := orderFindings(cfgJSON)
	if err != nil {
		out.Errors = append(out.Errors, "ingress order check: "+err.Error())
	}
	for _, f := range found {
		out.Errors = append(out.Errors, ingress.Message(f))
	}
	return out, nil
}

// checkServer checks one server of the adapted config: its site routes in
// order, then its error routes.
func checkServer(out *CaddyfileCheck, name string, srv *jsonServer, unprotected []string, used map[string]bool) {
	for _, r := range srv.Routes {
		w := &walker{named: srv.NamedRoutes}
		g := w.routes([]route{siteRoute(r)}, false)
		sc := SiteCheck{Server: name, Hosts: routeHosts(r), Schild: w.schild && g && len(w.backends) == 0 && !w.files, Backends: w.backends, Files: w.files}
		sc.Guarded = w.schild && len(w.backends) == 0
		if w.slashStar && !g {
			sc.Reason = "`schild /*` does not count as unconditional: Caddy's path matcher /* does not match the request target * (OPTIONS *), so such a request skips schild; write `schild` without a matcher"
		}
		refusePluginConfig(out, name, r, w)
		out.add(sc, unprotected, used)
	}
	if srv.Errors != nil {
		// handle_errors belongs to the server (the listener), not to the
		// site block it is written in: Caddy picks the error route by its
		// own matchers for an error of any site on this server, also of a
		// site without schild (a file_server 404, basic_auth 401, error).
		// So an error route that reaches a backend counts as protected
		// only when schild runs inside it (ADR-0014 re-measurement,
		// finding 1), whatever site it is attached to.
		for _, r := range srv.Errors.Routes {
			hosts := routeHosts(r)
			w := &walker{named: srv.NamedRoutes}
			w.routes([]route{siteRoute(r)}, false)
			if len(w.backends) == 0 {
				refusePluginConfig(out, name, r, w)
				continue
			}
			sc := SiteCheck{Server: name, Hosts: hosts, Backends: w.backends, Errors: true}
			for i := range sc.Backends {
				sc.Backends[i] += " (handle_errors)"
			}
			sc.Reason = "handle_errors belongs to the whole server and also handles errors of other sites on it (a missing file, basic_auth, error), so it must run schild itself"
			out.add(sc, unprotected, used)
		}
	}
}

// refusePluginConfig records the error of a schild handler that carries the
// `config` option of the Caddy plugin: under `schild run` the configuration
// is the schild.yaml that started the process, there is no second one.
func refusePluginConfig(out *CaddyfileCheck, server string, r route, w *walker) {
	if !w.pluginConfig {
		return
	}
	hosts := routeHosts(r)
	out.Errors = append(out.Errors, fmt.Sprintf("site %s: the schild option `config` is for a Caddy built with github.com/deutschland-schild/schild/gateway/caddyplugin; under `schild run` the configuration is the schild.yaml that started the process", SiteCheck{Server: server, Hosts: hosts}.Name()))
}

// warnUnusedUnprotected warns per entry of ingress.unprotected_sites that
// matched no site of the Caddyfile.
func warnUnusedUnprotected(out *CaddyfileCheck, unprotected []string, used map[string]bool) {
	for _, e := range unprotected {
		if !used[strings.ToLower(e)] {
			out.Warnings = append(out.Warnings, fmt.Sprintf("ingress.unprotected_sites: %s matches no site of the Caddyfile", e))
		}
	}
}

// orderFindings applies the contract's order rule (rewrite_before_schild)
// to apps.http.servers of the adapted config, decoded as a generic value
// with json.Number (the form contract/ingress reads).
func orderFindings(cfgJSON []byte) ([]ingress.Finding, error) {
	var cfg struct {
		Apps struct {
			HTTP struct {
				Servers map[string]any `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	dec := json.NewDecoder(bytes.NewReader(cfgJSON))
	dec.UseNumber()
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	return ingress.Check(cfg.Apps.HTTP.Servers)
}

func (c *CaddyfileCheck) add(sc SiteCheck, unprotected []string, used map[string]bool) {
	sc.Listed = len(sc.Hosts) > 0
	for _, h := range sc.Hosts {
		if !HostListed(h, unprotected) {
			sc.Listed = false
		}
	}
	if sc.Listed {
		for _, h := range sc.Hosts {
			for _, e := range unprotected {
				if HostListed(h, []string{e}) {
					used[strings.ToLower(e)] = true
				}
			}
		}
	}
	switch {
	case len(sc.Backends) > 0 && !sc.Listed:
		if sc.Errors {
			c.Errors = append(c.Errors, fmt.Sprintf("site %s reaches %s without schild: %s; add `schild` (or `import schild`) as the first line inside handle_errors",
				sc.Name(), strings.Join(sc.Backends, ", "), sc.Reason))
			break
		}
		if sc.Reason != "" {
			c.Errors = append(c.Errors, fmt.Sprintf("site %s reaches %s without schild: %s",
				sc.Name(), strings.Join(sc.Backends, ", "), sc.Reason))
			break
		}
		c.Errors = append(c.Errors, fmt.Sprintf("site %s reaches %s without schild: add `schild` (or `import schild`) to the site block, before it, or list the site in ingress.unprotected_sites",
			sc.Name(), strings.Join(sc.Backends, ", ")))
	case sc.Files && !sc.Listed && len(sc.Backends) == 0:
		c.Warnings = append(c.Warnings, fmt.Sprintf("site %s serves files without schild", sc.Name()))
	}
	c.Sites = append(c.Sites, sc)
}
