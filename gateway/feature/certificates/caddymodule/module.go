// Package caddymodule registers the rules about certificates with Caddy, as
// schild.certificates.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/certificates/internal"
)

func init() {
	caddy.RegisterModule(new(CertificatesServiceFactory))
}

// CertificatesServiceFactory is the Caddy module schild.certificates. All it does is check a
// config, so its service has nothing to do. It has no settings.
type CertificatesServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.certificates.
func (*CertificatesServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.certificates", New: func() caddy.Module { return new(CertificatesServiceFactory) }}
}

// CheckCaddyConfig refuses acme_server and warns about a DNS token that nothing can be
// obtained with.
func (*CertificatesServiceFactory) CheckCaddyConfig(next, running []byte, _ modules.CaddyConfigFor) ([]string, error) {
	placeholders := caddy.NewReplacer()
	return internal.CheckCaddyConfig(next, running, func(text string) string { return placeholders.ReplaceAll(text, "") })
}

func (*CertificatesServiceFactory) Build(context.Context, modules.SchildCore) (modules.SchildService, error) {
	return internal.NewCertificatesService(), nil
}

var (
	_ modules.SchildServiceFactory = (*CertificatesServiceFactory)(nil)
	_ modules.ChecksCaddyConfig    = (*CertificatesServiceFactory)(nil)
)
