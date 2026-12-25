package caddy_config

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// proxiesInFront reads trusted_proxies and client_ip_headers of the servers in the Caddy config
// cfgJSON. Schild has one answer to who a client is, for its limits and its blocks alike. So the
// servers that name proxies have to name the same ones, and they hold for every server.
func proxiesInFront(cfgJSON []byte) (modules.ProxiesInFront, error) {
	type server struct {
		TrustedProxies *struct {
			Source string   `json:"source"`
			Ranges []string `json:"ranges"`
		} `json:"trusted_proxies"`
		ClientIPHeaders []string `json:"client_ip_headers"`
	}
	var c struct {
		Apps struct {
			HTTP struct {
				Servers map[string]server `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(cfgJSON, &c); err != nil {
		return modules.ProxiesInFront{}, err
	}
	var found *modules.ProxiesInFront
	for _, name := range slices.Sorted(maps.Keys(c.Apps.HTTP.Servers)) {
		s := c.Apps.HTTP.Servers[name]
		if s.TrustedProxies == nil {
			continue
		}
		if s.TrustedProxies.Source != "static" {
			return modules.ProxiesInFront{}, fmt.Errorf("caddyfile: trusted_proxies %s: schild has to know the addresses of the proxies, write them as `trusted_proxies static RANGES`", s.TrustedProxies.Source)
		}
		here := modules.ProxiesInFront{Trusted: s.TrustedProxies.Ranges, Headers: s.ClientIPHeaders}
		if found != nil && (!slices.Equal(found.Trusted, here.Trusted) || !slices.Equal(found.Headers, here.Headers)) {
			return modules.ProxiesInFront{}, errors.New("caddyfile: two `servers` options differ in trusted_proxies or client_ip_headers. Schild counts a client the same way on every address: write the same into both, or one `servers` option without an address")
		}
		found = &here
	}
	if found == nil {
		return modules.ProxiesInFront{}, nil
	}
	return *found, nil
}
