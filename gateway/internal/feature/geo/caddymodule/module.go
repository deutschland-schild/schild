// Package caddymodule registers the geo lookup with Caddy. In a build that does
// not import it the country and the network of every address are unknown.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
)

func init() {
	caddy.RegisterModule(new(GeoModule))
}

// directories holds what outlives a reload, by the directory the databases are
// downloaded into: that is what two configs must not write at once. The
// database itself is opened anew with every config, which costs little.
var directories = caddy.NewUsagePool()

type directory struct{ *geo.Shared }

// Destruct implements caddy.Destructor.
func (directory) Destruct() error { return nil }

// GeoModule is the Caddy module schild.geo.
type GeoModule struct {
	dir string // the key in directories, "" before New
}

// CaddyModule implements caddy.Module.
func (*GeoModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.geo", New: func() caddy.Module { return new(GeoModule) }}
}

// New implements modules.Module.
func (m *GeoModule) New(_ context.Context, c modules.Core) (modules.Running, error) {
	g := c.Config().Geo
	dir := geo.ProviderDir(g)
	d, _, err := directories.LoadOrNew(dir, func() (caddy.Destructor, error) { return directory{geo.NewShared()}, nil })
	if err != nil {
		return nil, err
	}
	m.dir = dir
	return geo.NewService(g, d.(directory).Shared, c.Log), nil
}

// Cleanup implements caddy.CleanerUpper.
func (m *GeoModule) Cleanup() error {
	if m.dir == "" {
		return nil
	}
	_, err := directories.Delete(m.dir)
	return err
}

var (
	_ modules.Module     = (*GeoModule)(nil)
	_ caddy.CleanerUpper = (*GeoModule)(nil)
)
