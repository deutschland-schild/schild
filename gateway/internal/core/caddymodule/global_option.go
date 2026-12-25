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
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
)

func init() {
	httpcaddyfile.RegisterGlobalOption("schild", parseGlobalOption)
}

// parseGlobalOption reads the global option schild of a Caddyfile, which has the settings of the
// gateway itself (gateway_settings) and a block for each module with settings:
//
//	{
//		schild {
//			node_name web-1
//			waf {
//				crs {
//					state detect
//				}
//			}
//		}
//	}
//
// The result is the app schild, with the settings of the modules in apps.schild.modules.
func parseGlobalOption(d *caddyfile.Dispenser, before any) (any, error) {
	d.Next() // schild
	if before != nil {
		return nil, d.Err("the global option schild is there twice")
	}
	if d.NextArg() {
		return nil, d.ArgErr()
	}
	known := Modules()
	app, settings := map[string]any{}, map[string]json.RawMessage{}
	ofGateway := reflect.TypeFor[gateway_settings.GatewaySettings]()
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		name := d.Val()
		value, isSetting, err := caddyfile_settings.ReadLine(d, ofGateway, app[name])
		if err != nil {
			return nil, err
		}
		if isSetting {
			app[name] = value
			continue
		}
		factory, ok := known["schild."+name]
		if !ok {
			names := make([]string, 0, len(known))
			for id := range known {
				names = append(names, strings.TrimPrefix(id, "schild."))
			}
			slices.Sort(names)
			return nil, d.Errf("schild has no module %q in this build, it has: %s. The settings of the gateway itself are: %s", name, strings.Join(names, ", "), strings.Join(caddyfile_settings.NamesOf(ofGateway), ", "))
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
	app["modules"] = settings
	return httpcaddyfile.App{Name: "schild", Value: caddyconfig.JSON(app, nil)}, nil
}
