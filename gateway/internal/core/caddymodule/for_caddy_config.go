package caddymodule

// What core/caddy_config needs of this package while it makes the config of Caddy.

// RequestSeenHandler is the handler LimitConnsOfServers puts in front of every server.
const RequestSeenHandler = requestSeenName

// LimitConnsOfServers puts the limit of open connections around the listeners of
// every server in config.
func LimitConnsOfServers(config map[string]any) { limitAllConns(config) }

// WithoutGateway runs f, in which the directive `schild` is satisfied by a gateway
// that never starts. A check of the Caddyfile alone has no schild.yaml, no database
// and no app schild.
func WithoutGateway(f func() error) error {
	defer func(g *Gateway) { standIn = g }(standIn)
	standIn = new(Gateway)
	return f()
}
