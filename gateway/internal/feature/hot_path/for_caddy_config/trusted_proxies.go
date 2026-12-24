package for_caddy_config

import "net/netip"

// TrustedProxiesWarning: ingress.trusted_proxies drives schild's own client
// attribution in every mode, but in ingress mode Caddy reads its proxies from
// the Caddyfile. Without them there, Caddy replaces X-Forwarded-For towards
// the backend with the proxy's address. Loopback entries (the default) do not
// matter: nothing forwards through them in ingress mode.
func TrustedProxiesWarning(cfgJSON []byte, trusted []string) string {
	external := false
	for _, c := range trusted {
		if p, err := netip.ParsePrefix(c); err == nil && !p.Addr().IsLoopback() {
			external = true
		}
	}
	if !external {
		return ""
	}
	servers, _, err := asOperatorWrote(cfgJSON)
	if err != nil {
		return ""
	}
	for _, s := range servers {
		server, _ := s.(map[string]any)
		if routes, _ := server["routes"].([]any); len(routes) == 0 && server["errors"] == nil {
			continue // it reaches no backend: the server of the redirects
		}
		if _, set := server["trusted_proxies"]; !set {
			return "ingress.trusted_proxies only sets the client address schild sees; the Caddyfile has no trusted_proxies, so the backend gets the proxy's address in X-Forwarded-For. Add `servers { trusted_proxies static ... }` to the global options with the same ranges"
		}
	}
	return ""
}
