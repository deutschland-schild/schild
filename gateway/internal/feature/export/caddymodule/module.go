// Package caddymodule registers the export with Caddy. A build that does not
// import it sends no events and no requests to other systems.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/export"
)

func init() {
	caddy.RegisterModule(new(ExportModule))
}

// ExportModule is the Caddy module schild.export. Nothing of it outlives a reload:
// the old instance sends what it has queued when it stops.
type ExportModule struct{}

// CaddyModule implements caddy.Module.
func (*ExportModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.export", New: func() caddy.Module { return new(ExportModule) }}
}

// New implements modules.Module.
func (*ExportModule) New(_ context.Context, c modules.Core) (modules.Running, error) {
	d, err := export.New(c.Config().Export, c.Events.Node(), c.Metrics, c.Log)
	if err != nil {
		return nil, err
	}
	return d, nil
}

var _ modules.Module = (*ExportModule)(nil)
