package caddy_config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/deutschland-schild/schild/contract/ingress"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config/site_routes"
)

// Directive check on the adapted Caddy JSON config: every site block that
// reaches a backend must do so behind schild (unless listed as unprotected),
// and no request rewrite may run before the first schild handler
// (contract/ingress, rule rewrite_before_schild).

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
	var c struct {
		Apps struct {
			HTTP struct {
				Servers map[string]json.RawMessage `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(cfgJSON, &c); err != nil {
		return CaddyfileCheck{}, fmt.Errorf("caddyfile: adapted config: %w", err)
	}
	if len(c.Apps.HTTP.Servers) == 0 {
		return CaddyfileCheck{Sites: []site_routes.SiteRoute{}, Errors: []string{"the Caddyfile defines no site"}}, nil
	}
	sites, err := site_routes.Read(cfgJSON, unprotected)
	if err != nil {
		return CaddyfileCheck{}, err
	}
	out := CaddyfileCheck{Sites: sites}
	for _, s := range sites {
		out.judge(s)
	}
	out.warnUnusedUnprotected(sites, unprotected)
	found, err := orderFindings(cfgJSON)
	if err != nil {
		out.Errors = append(out.Errors, "ingress order check: "+err.Error())
	}
	for _, f := range found {
		out.Errors = append(out.Errors, ingress.Message(f))
	}
	return out, nil
}

// judge records what is wrong with one site.
func (c *CaddyfileCheck) judge(s site_routes.SiteRoute) {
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
func (c *CaddyfileCheck) warnUnusedUnprotected(sites []site_routes.SiteRoute, unprotected []string) {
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
