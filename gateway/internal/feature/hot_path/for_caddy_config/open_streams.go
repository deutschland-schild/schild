package for_caddy_config

import "time"

// streamCloseDelay is how long a WebSocket stays open after a reload replaced its config.
const streamCloseDelay = 5 * time.Minute

// KeepStreams lets every reverse_proxy of config keep its WebSockets for a while after a
// reload: Caddy would end them at once. A reload replaces the whole config, so a changed
// dynamic route would end those of every website. A value of the operator stays, except 0,
// which Caddy leaves out of the config.
func KeepStreams(config map[string]any) {
	apps, _ := config["apps"].(map[string]any)
	keepStreamsIn(apps["http"])
}

// keepStreamsIn looks in every place: a reverse_proxy lies in routes, named routes, error
// routes, and in handle_response of another one.
func keepStreamsIn(part any) {
	switch part := part.(type) {
	case []any:
		for _, p := range part {
			keepStreamsIn(p)
		}
	case map[string]any:
		if _, set := part["stream_close_delay"]; part["handler"] == "reverse_proxy" && !set {
			part["stream_close_delay"] = streamCloseDelay.String()
		}
		for _, p := range part {
			keepStreamsIn(p)
		}
	}
}
