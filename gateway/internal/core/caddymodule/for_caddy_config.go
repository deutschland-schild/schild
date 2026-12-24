package caddymodule

// What core/caddy_config needs of this package while it makes the config of Caddy.

// LimitConnsOfServers puts the limit of open connections around the listeners of
// every server in config.
func LimitConnsOfServers(config map[string]any) { limitAllConns(config) }
