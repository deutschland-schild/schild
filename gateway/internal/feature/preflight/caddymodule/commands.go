// Package caddymodule registers `schild preflight`. There is no Caddy module
// schild.preflight.
package caddymodule

import (
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/feature/preflight/impl"
)

func init() {
	command_line.Register(impl.PreflightCommand)
}
