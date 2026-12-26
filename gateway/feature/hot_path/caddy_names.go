package hot_path

// The Caddy modules of the hot path that schild puts into every server of a config. An
// operator never writes them.
const (
	// ConnectionLimitsWrapper is the listener wrapper with the limits of connections.
	ConnectionLimitsWrapper = "schild_conns"
	// RequestSeenHandler is the handler of the first route of every server.
	RequestSeenHandler = "schild_request_seen"
)

// The routes that schild itself puts in front of a server (internal/hardened_servers). Each matches
// every request and lets it pass, so they are no site of the operator.

// RequestSeenRoute tells the limits of connections that a request has come.
func RequestSeenRoute() map[string]any {
	return map[string]any{"handle": []any{map[string]any{"handler": RequestSeenHandler}}}
}

// HideServerHeadersRoute removes Server and Via from the answers. Caddy sets Server before
// any route runs, so the first handler takes it off the header map at once, which also
// covers an answer of the error path. The second acts when the answer is written: Via and
// the Server of the backend come later.
func HideServerHeadersRoute() map[string]any {
	return map[string]any{"handle": []any{
		map[string]any{"handler": "headers", "response": map[string]any{"delete": []any{"Server"}}},
		map[string]any{"handler": "headers", "response": map[string]any{"delete": []any{"Server", "Via"}, "deferred": true}},
	}}
}
