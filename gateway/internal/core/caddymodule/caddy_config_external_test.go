package caddymodule_test

import (
	"cmp"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config/site_routes"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	hot_path "github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/no_backend_without_schild"
)

func init() {
	caddymodule.ReadCaddyfile = caddy_config.ReadCaddyfile
	caddymodule.ListenAddresses = caddy_config.ListenAddresses
	caddymodule.DNSTokenProblems = caddy_config.DNSTokenProblems
	caddymodule.CheckConfig = func(cfgJSON []byte) (caddymodule.CaddyfileCheck, error) {
		found, err := no_backend_without_schild.CheckConfig(cfgJSON)
		if err != nil {
			return caddymodule.CaddyfileCheck{}, err
		}
		sites, err := site_routes.Read(cfgJSON)
		return checkOf(caddy_config.CaddyfileCheck{Sites: sites, Errors: found.Errors, Warnings: found.Warnings}), err
	}
	caddymodule.PrepareIngress = func(o caddymodule.IngressOptions) (*caddymodule.Ingress, error) {
		n, err := caddy_config.ConfigFor{Site: &config.Site{Ingress: config.Ingress{Caddyfile: o.Caddyfile, CaddyStorage: cmp.Or(o.Storage, o.DefaultStorage)}},
			Loaded: map[string]modules.SchildServiceFactory{"schild.hot_path": new(hot_path.HotPathServiceFactory)}}.CheckCaddyfile(nil, nil)
		if n.Ingress == nil {
			return nil, err
		}
		return &caddymodule.Ingress{JSON: n.Ingress.JSON, Check: checkOf(n.Ingress.Check)}, err
	}
	caddymodule.ValidateIngress = func(ing *caddymodule.Ingress, fallbackDirs ...string) error {
		return (&caddy_config.Ingress{JSON: ing.JSON}).Validate(fallbackDirs...)
	}
}

func checkOf(c caddy_config.CaddyfileCheck) caddymodule.CaddyfileCheck {
	out := caddymodule.CaddyfileCheck{Errors: c.Errors, Warnings: c.Warnings}
	for _, s := range c.Sites {
		out.Sites = append(out.Sites, caddymodule.SiteCheck{Schild: s.Schild})
	}
	return out
}
