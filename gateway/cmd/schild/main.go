// Command schild is the Schild Gateway: a reverse proxy with WAF (Caddy,
// Coraza, OWASP CRS, CrowdSec Hub rules) and local events, with its
// dashboard and the server check of its own host (`schild check`).
// schild-agent (cmd/schild-agent) for app servers behind it is not part of
// the first version.
//
// It is a Caddy with the modules of gateway/caddyplugin and the commands of
// commands.go. Multipath TCP stays off for every listener (multipath_test.go).
//
//go:debug multipathtcp=0
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"

	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
)

func main() {
	command_line.ExitOn(prepareCaddy())
	caddycmd.Main()
}
