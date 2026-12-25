package impl

import (
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/hardened_servers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/no_backend_without_schild"
)

// streamCloseDelay is how long a WebSocket stays open after a reload replaced its config.
const streamCloseDelay = 5 * time.Minute

// gracePeriod is how long a stop waits for running requests.
const gracePeriod = 30 * time.Second

// ChangeCaddyConfig hardens every server, keeps open WebSockets over a reload and makes every
// stop end. The factory
// calls it with its settings, because no service exists while a config is made.
func ChangeCaddyConfig(next map[string]any, settings config.HotPathConfig) {
	hardened_servers.HardenServers(next, !settings.ExposeServerHeaders)
	keepStreams(next)
	boundStop(next)
}

// CheckCaddyConfig refuses a config that lets a request reach a backend without schild.
func CheckCaddyConfig(next, running []byte, settings config.HotPathConfig) ([]string, error) {
	if err := hardened_servers.CheckHardenedServers(next, !settings.ExposeServerHeaders); err != nil {
		return nil, err
	}
	found, err := no_backend_without_schild.CheckConfig(next)
	if err != nil {
		return nil, err
	}
	if running != nil {
		// The command has printed the warnings: they are about the Caddyfile alone.
		return nil, found.Err()
	}
	return found.Warnings, found.Err()
}

// keepStreams lets every reverse_proxy of config keep its WebSockets for a while after a
// reload: Caddy would end them at once. A reload replaces the whole config, so a changed
// dynamic route would end those of every website. A value of the operator stays, except 0,
// which Caddy leaves out of the config.
func keepStreams(config map[string]any) {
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

// boundStop makes every stop end. Without a grace_period Caddy waits for running requests
// without limit, and a WebSocket over HTTP/2 or HTTP/3 is one. A value of the operator stays,
// except 0, which Caddy leaves out of the config. So does the value of a group
// (cluster.drain.grace_s), which its module has set before: they change a config in the
// order of their IDs.
func boundStop(config map[string]any) {
	apps, _ := config["apps"].(map[string]any)
	h, _ := apps["http"].(map[string]any)
	if _, set := h["grace_period"]; h != nil && !set {
		h["grace_period"] = gracePeriod.String()
	}
}
