// Package caddymodule registers `schild status` and `schild health`. There is no Caddy module
// schild.status_command.
package caddymodule

import (
	"github.com/deutschland-schild/schild/gateway/core/command_line"
	"github.com/deutschland-schild/schild/gateway/feature/status_command/internal"
)

func init() {
	command_line.Register(internal.StatusCommand)
	command_line.Register(internal.HealthCommand)
}
