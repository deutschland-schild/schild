package for_caddy_config

import "time"

// gracePeriod is how long a stop waits for running requests.
const gracePeriod = 30 * time.Second

// BoundStop makes every stop end. Without a grace_period Caddy waits for running requests
// without limit, and a WebSocket over HTTP/2 or HTTP/3 is one. A value of the operator stays,
// except 0, which Caddy leaves out of the config. So does the value of a group
// (cluster.drain.grace_s), which its module has set before: they change a config in the
// order of their IDs.
func BoundStop(config map[string]any) {
	apps, _ := config["apps"].(map[string]any)
	h, _ := apps["http"].(map[string]any)
	if _, set := h["grace_period"]; h != nil && !set {
		h["grace_period"] = gracePeriod.String()
	}
}
