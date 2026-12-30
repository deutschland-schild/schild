package caddy_config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/caddyserver/caddy/v2"
)

// notOfTheSites are the parts of a config of Caddy that say nothing about the websites: where
// this gateway keeps its files and logs, and how it is reached for commands.
var notOfTheSites = []string{"admin", "storage", "logging"}

// sitesDigest is the SHA-256 of what a Caddyfile says about the websites and to Caddy, in hex:
// everything but the settings of schild outside of the sites and notOfTheSites. The host of a listen address does not count,
// because `bind` often names the address of the one server. "" for a config that is no JSON.
func sitesDigest(cfgJSON []byte) string {
	var config map[string]any
	if json.Unmarshal(cfgJSON, &config) != nil || config == nil {
		return ""
	}
	for _, part := range notOfTheSites {
		delete(config, part)
	}
	apps, _ := config["apps"].(map[string]any)
	delete(apps, "schild")
	http, _ := apps["http"].(map[string]any)
	servers, _ := http["servers"].(map[string]any)
	for _, server := range servers {
		server, _ := server.(map[string]any)
		listen, _ := server["listen"].([]any)
		for i, address := range listen {
			listen[i] = withoutHost(address)
		}
	}
	text, _ := json.Marshal(config) // the keys of a map come in order
	sum := sha256.Sum256(text)
	return hex.EncodeToString(sum[:])
}

// withoutHost is a listen address without the host. A socket stays as it is.
func withoutHost(address any) any {
	text, _ := address.(string)
	network, _, port, err := caddy.SplitNetworkAddress(text)
	if err != nil || port == "" {
		return address
	}
	return caddy.JoinNetworkAddress(network, "", port)
}
