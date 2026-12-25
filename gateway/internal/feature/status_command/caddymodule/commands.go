// Package caddymodule registers `schild status` and `schild health`. There is no Caddy module
// schild.status_command.
package caddymodule

import (
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/feature/status_command/impl"
)

func init() {
	command_line.Register(impl.StatusCommand)
	command_line.Register(impl.HealthCommand)
}
