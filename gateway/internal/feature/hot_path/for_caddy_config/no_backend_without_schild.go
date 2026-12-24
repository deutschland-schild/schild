package for_caddy_config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/deutschland-schild/schild/contract/ingress"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config/site_routes"
)

// Findings are what CheckConfig says about a config. An error refuses it.
type Findings struct {
	Errors, Warnings []string
}

// Err joins the errors, nil without any.
func (f *Findings) Err() error {
	var all []error
	for _, text := range f.Errors {
		all = append(all, errors.New(text))
	}
	return errors.Join(all...)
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
func CheckConfig(cfgJSON []byte, unprotected []string) (Findings, error) {
	servers, cfgJSON, err := asOperatorWrote(cfgJSON)
	if err != nil {
		return Findings{}, err
	}
	if len(servers) == 0 {
		return Findings{Errors: []string{"the Caddyfile defines no site"}}, nil
	}
	sites, err := site_routes.Read(cfgJSON, unprotected)
	if err != nil {
		return Findings{}, err
	}
	var out Findings
	for _, s := range sites {
		out.judge(s)
	}
	out.warnUnusedUnprotected(sites, unprotected)
	found, err := ingress.Check(servers)
	if err != nil {
		out.Errors = append(out.Errors, "ingress order check: "+err.Error())
	}
	for _, f := range found {
		out.Errors = append(out.Errors, ingress.Message(f))
	}
	return out, nil
}

// asOperatorWrote is the config without what HardenServers adds to it, and its servers in
// the form contract/ingress reads (json.Number). A finding names the place of a route in
// its server, and the operator counts the routes of the Caddyfile.
func asOperatorWrote(cfgJSON []byte) (servers map[string]any, without []byte, err error) {
	var c map[string]any
	dec := json.NewDecoder(bytes.NewReader(cfgJSON))
	dec.UseNumber()
	if err := dec.Decode(&c); err != nil {
		return nil, nil, fmt.Errorf("caddyfile: adapted config: %w", err)
	}
	apps, _ := c["apps"].(map[string]any)
	h, _ := apps["http"].(map[string]any)
	servers, _ = h["servers"].(map[string]any)
	for name, s := range servers {
		server, _ := s.(map[string]any)
		routes, _ := server["routes"].([]any)
		others := slices.DeleteFunc(routes, isFrontRoute)
		if len(others) == len(routes) {
			continue
		}
		server["routes"] = others
		if len(others) == 0 && strings.HasPrefix(name, redirectServer) {
			delete(servers, name)
		}
	}
	without, err = json.Marshal(c)
	return servers, without, err
}

// judge records what is wrong with one site.
func (c *Findings) judge(s site_routes.SiteRoute) {
	if s.PluginConfig {
		// Under `schild run` the configuration is the schild.yaml that started the
		// process, there is no second one.
		c.Errors = append(c.Errors, fmt.Sprintf("site %s: the schild option `config` is for a Caddy built with github.com/deutschland-schild/schild/gateway/caddyplugin; under `schild run` the configuration is the schild.yaml that started the process", s.Name()))
	}
	if s.Listed {
		return
	}
	if len(s.Backends) == 0 {
		if s.Files {
			c.Warnings = append(c.Warnings, fmt.Sprintf("site %s serves files without schild", s.Name()))
		}
		return
	}
	reaches := fmt.Sprintf("site %s reaches %s without schild: ", s.Name(), strings.Join(s.Backends, ", "))
	switch {
	case s.Errors:
		c.Errors = append(c.Errors, reaches+s.Reason+"; add `schild` (or `import schild`) as the first line inside handle_errors")
	case s.Reason != "":
		c.Errors = append(c.Errors, reaches+s.Reason)
	default:
		c.Errors = append(c.Errors, reaches+"add `schild` (or `import schild`) to the site block, before it, or list the site in ingress.unprotected_sites")
	}
}

// warnUnusedUnprotected warns per entry of ingress.unprotected_sites that
// matched no site of the Caddyfile.
func (c *Findings) warnUnusedUnprotected(sites []site_routes.SiteRoute, unprotected []string) {
	for _, entry := range unprotected {
		if !usedBy(sites, entry) {
			c.Warnings = append(c.Warnings, fmt.Sprintf("ingress.unprotected_sites: %s matches no site of the Caddyfile", entry))
		}
	}
}

func usedBy(sites []site_routes.SiteRoute, entry string) bool {
	for _, s := range sites {
		if !s.Listed {
			continue
		}
		for _, h := range s.Hosts {
			if site_routes.HostListed(h, []string{entry}) {
				return true
			}
		}
	}
	return false
}
