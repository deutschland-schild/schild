// Package caddymodule registers `schild init`. There is no Caddy module schild.setup_wizard.
package caddymodule

import (
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/feature/setup_wizard/impl"
)

func init() {
	command_line.Register(impl.InitCommand)
}
