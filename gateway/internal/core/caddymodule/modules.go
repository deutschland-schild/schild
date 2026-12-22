package caddymodule

import (
	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Modules returns the modules of Schild this Caddy was built with, by the ID
// they have in Caddy. Each is a fresh value that no config uses yet.
func Modules() map[string]modules.Module {
	found := map[string]modules.Module{}
	for _, info := range caddy.GetModules("schild") {
		if m, ok := info.New().(modules.Module); ok {
			found[string(info.ID)] = m
		}
	}
	return found
}
