package hot_path

// The Caddy modules of the hot path that schild puts into every server of a config. An
// operator never writes them.
const (
	// ConnectionLimitsWrapper is the listener wrapper with the limits of connections.
	ConnectionLimitsWrapper = "schild_conns"
	// RequestSeenHandler is the handler of the first route of every server.
	RequestSeenHandler = "schild_request_seen"
)
