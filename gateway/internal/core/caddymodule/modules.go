package caddymodule

import (
	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Modules returns the modules of Schild this Caddy was built with, by the ID
// they have in Caddy. Each is a fresh value that no config uses yet.
func Modules() map[string]modules.SchildServiceFactory {
	found := map[string]modules.SchildServiceFactory{}
	for _, info := range caddy.GetModules("schild") {
		if m, ok := info.New().(modules.SchildServiceFactory); ok {
			found[string(info.ID)] = m
		}
	}
	return found
}
