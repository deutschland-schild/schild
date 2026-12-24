// Package caddy_config makes the config Caddy runs, and checks it: it reads the
// Caddyfile that ingress.caddyfile names, puts the config of a module behind it
// (modules.HasCaddyfile), lets Caddy's own adapter make JSON of both, and checks that
// schild protects every website in it. The gateway and the commands of the host use the
// same check.
package caddy_config
