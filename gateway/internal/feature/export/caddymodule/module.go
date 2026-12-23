// Package caddymodule registers the export with Caddy, as schild.export.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/export/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/export/impl"
)

func init() {
	caddy.RegisterModule(new(ExportServiceFactory))
}

// ExportServiceFactory is the Caddy module schild.export. Caddy makes one for every
// config and fills in its settings, and Build makes the ExportService that runs.
type ExportServiceFactory struct {
	// The settings: Caddy fills the fields from the JSON of the module, by their
	// json tags. An unknown key is refused.
	config.ExportConfig
}

// CaddyModule gives the module its name in the config, schild.export.
func (*ExportServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.export", New: func() caddy.Module { return new(ExportServiceFactory) }}
}

func (m *ExportServiceFactory) Provision(caddy.Context) error {
	m.SetDefaults()
	return nil
}

func (m *ExportServiceFactory) Validate() error { return m.Check() }

func (m *ExportServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	e, err := impl.NewExportService(m.ExportConfig, c.Events.Node(), c.Metrics, c.Log)
	if err != nil {
		return nil, err // not e: a nil pointer is no nil interface
	}
	return e, nil
}

var (
	_ modules.SchildServiceFactory = (*ExportServiceFactory)(nil)
	_ caddy.Provisioner            = (*ExportServiceFactory)(nil)
	_ caddy.Validator              = (*ExportServiceFactory)(nil)
)
