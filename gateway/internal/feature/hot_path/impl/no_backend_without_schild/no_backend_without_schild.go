// Package no_backend_without_schild reads a config of Caddy and refuses one with a site that
// reaches a backend without schild, unless its site block says `schild off`.
package no_backend_without_schild

import (
	"errors"
	"fmt"
	"strings"

	"github.com/deutschland-schild/schild/contract/ingress"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config/site_routes"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/hardened_servers"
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
// must do so behind the schild handler, or say `schild off` for the whole
// site block; file_server without schild is a warning. No request rewrite
// may run before the schild handler that first inspects the request
// (contract/ingress, rule rewrite_before_schild, ADR-0014 amendment). The check reads the
// adapted JSON, never the Caddyfile text, so imports, snippets and named
// routes count as Caddy sees them.
func CheckConfig(cfgJSON []byte) (Findings, error) {
	servers, cfgJSON, err := hardened_servers.AsOperatorWrote(cfgJSON)
	if err != nil {
		return Findings{}, err
	}
	if len(servers) == 0 {
		return Findings{Errors: []string{"the Caddyfile defines no site"}}, nil
	}
	sites, err := site_routes.Read(cfgJSON)
	if err != nil {
		return Findings{}, err
	}
	var out Findings
	for _, s := range sites {
		out.judge(s)
	}
	found, err := ingress.Check(servers)
	if err != nil {
		out.Errors = append(out.Errors, "ingress order check: "+err.Error())
	}
	for _, f := range found {
		out.Errors = append(out.Errors, ingress.Message(f))
	}
	return out, nil
}

// judge records what is wrong with one site.
func (c *Findings) judge(s site_routes.SiteRoute) {
	if s.PluginConfig {
		// Under `schild run` the configuration is the schild.yaml that started the
		// process, there is no second one.
		c.Errors = append(c.Errors, fmt.Sprintf("site %s: the schild option `config` is for a Caddy built with github.com/deutschland-schild/schild/gateway/caddyplugin; under `schild run` the configuration is the schild.yaml that started the process", s.Name()))
	}
	switch {
	case s.OffForAPart:
		c.Errors = append(c.Errors, fmt.Sprintf("site %s: `schild off` holds for a whole site block: write it at the top of the site block, without a matcher", s.Name()))
		return
	case s.Off && s.RunsSchild:
		c.Errors = append(c.Errors, fmt.Sprintf("site %s has `schild` and `schild off`: a site block has one of them", s.Name()))
		return
	case s.Off:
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
		c.Errors = append(c.Errors, reaches+"add `schild` (or `import schild`) to the site block, before it. A site that shall stay without schild on purpose says `schild off`")
	}
}
