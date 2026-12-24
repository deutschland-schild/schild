package caddymodule

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"

	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddyfile_settings"
)

func init() {
	httpcaddyfile.RegisterGlobalOption("schild", parseGlobalOption)
}

// parseGlobalOption reads the global option schild of a Caddyfile, which has a block for
// each module with settings:
//
//	{
//		schild {
//			waf {
//				crs {
//					state detect
//				}
//			}
//		}
//	}
//
// The result is the app schild with the settings in apps.schild.modules.
func parseGlobalOption(d *caddyfile.Dispenser, before any) (any, error) {
	d.Next() // schild
	if before != nil {
		return nil, d.Err("the global option schild is there twice")
	}
	if d.NextArg() {
		return nil, d.ArgErr()
	}
	known := Modules()
	settings := map[string]json.RawMessage{}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		name := d.Val()
		factory, ok := known["schild."+name]
		if !ok {
			names := make([]string, 0, len(known))
			for id := range known {
				names = append(names, strings.TrimPrefix(id, "schild."))
			}
			slices.Sort(names)
			return nil, d.Errf("schild has no module %q in this build, it has: %s", name, strings.Join(names, ", "))
		}
		if _, twice := settings[name]; twice {
			return nil, d.Errf("%s is there twice", name)
		}
		own, err := caddyfile_settings.Read(d, reflect.TypeOf(factory).Elem())
		if err != nil {
			return nil, err
		}
		settings[name] = caddyconfig.JSON(own, nil)
	}
	return httpcaddyfile.App{Name: "schild", Value: caddyconfig.JSON(map[string]any{"modules": settings}, nil)}, nil
}
