//go:build !release

package main

// v0.4 (MVP-19, D31): gateway without the network and schild as ingress with
// the operator's Caddyfile. Appended after the MVP-18 vectors so every
// earlier vector keeps its number.

// standaloneConfig is a production gateway: no keys, plain proxy
// to upstream. D72: there is no network section any more.
func standaloneConfig() map[string]any {
	return map[string]any{
		"config_version": 0,
		"profile":        "production",
		"node_name":      "web-1",
		"upstream":       map[string]any{"url": "http://app:80"},
	}
}

// caddyIngress replaces the plain proxy by the operator's Caddyfile.
func caddyIngress(m map[string]any) map[string]any {
	delete(m, "upstream")
	m["ingress"] = map[string]any{"caddyfile": "/etc/caddy/Caddyfile", "storage": "/data/caddy"}
	return m
}
