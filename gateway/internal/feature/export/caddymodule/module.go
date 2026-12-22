// Package caddymodule registers the export with Caddy, as schild.export.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/export/impl"
)

func init() {
	caddy.RegisterModule(new(ExportServiceFactory))
}

// ExportServiceFactory is the Caddy module schild.export. Caddy makes an empty one for
// every config, and Build makes the ExportService that runs.
type ExportServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.export.
func (*ExportServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.export", New: func() caddy.Module { return new(ExportServiceFactory) }}
}

func (*ExportServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	e, err := impl.NewExportService(c.Config().Export, c.Events.Node(), c.Metrics, c.Log)
	if err != nil {
		return nil, err // not e: a nil pointer is no nil interface
	}
	return e, nil
}

var _ modules.SchildServiceFactory = (*ExportServiceFactory)(nil)
