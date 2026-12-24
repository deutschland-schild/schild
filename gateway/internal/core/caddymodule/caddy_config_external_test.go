package caddymodule_test

import (
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
)

func init() {
	caddymodule.ReadCaddyfile = caddy_config.ReadCaddyfile
	caddymodule.ListenAddresses = caddy_config.ListenAddresses
	caddymodule.DNSTokenProblems = caddy_config.DNSTokenProblems
	caddymodule.CheckConfig = func(config []byte, unprotected []string) (caddymodule.CaddyfileCheck, error) {
		c, err := caddy_config.CheckConfig(config, unprotected)
		return checkOf(c), err
	}
	caddymodule.PrepareIngress = func(o caddymodule.IngressOptions) (*caddymodule.Ingress, error) {
		ing, err := caddy_config.PrepareIngress(caddy_config.IngressOptions{Caddyfile: o.Caddyfile, Storage: o.Storage,
			DefaultStorage: o.DefaultStorage, ExposeServerHeaders: o.ExposeServerHeaders})
		if ing == nil {
			return nil, err
		}
		return &caddymodule.Ingress{JSON: ing.JSON, Check: checkOf(ing.Check)}, err
	}
	caddymodule.ValidateIngress = func(ing *caddymodule.Ingress, fallbackDirs ...string) error {
		return caddy_config.ValidateIngress(&caddy_config.Ingress{JSON: ing.JSON}, fallbackDirs...)
	}
}

func checkOf(c caddy_config.CaddyfileCheck) caddymodule.CaddyfileCheck {
	out := caddymodule.CaddyfileCheck{Errors: c.Errors, Warnings: c.Warnings}
	for _, s := range c.Sites {
		out.Sites = append(out.Sites, caddymodule.SiteCheck{Schild: s.Schild})
	}
	return out
}
