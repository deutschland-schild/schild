package for_caddy_config

import (
	"encoding/json"
	"fmt"
	"net"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

// redirectServer is the start of the name of a server that writeOutRedirects adds.
const redirectServer = "schild_redirects"

// HardenServers puts the limits of connections around every server of config and refuses
// QUIC 0-RTT there. With hideServerHeaders no answer has the headers Server and Via.
func HardenServers(config map[string]any, hideServerHeaders bool) {
	apps, _ := config["apps"].(map[string]any)
	h, _ := apps["http"].(map[string]any)
	servers, _ := h["servers"].(map[string]any)
	if len(servers) == 0 {
		return
	}
	writeOutRedirects(h, servers)
	for _, s := range servers {
		server, ok := s.(map[string]any)
		if !ok {
			continue
		}
		limitConns(server)
		// Caddy allows 0-RTT unless a server says otherwise, and early data can be
		// replayed: a captured request would run again, and before the handshake
		// completes the client address is not proven yet.
		server["allow_0rtt"] = false
		if hideServerHeaders {
			putInFront(server, hot_path.HideServerHeadersRoute())
		}
	}
}

// CheckHardenedServers refuses a config with a server that HardenServers has not seen, or
// that another module changed back.
func CheckHardenedServers(cfgJSON []byte) error {
	var c struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Wrappers []struct {
						Wrapper string `json:"wrapper"`
					} `json:"listener_wrappers"`
					Routes    []any `json:"routes"`
					EarlyData *bool `json:"allow_0rtt"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(cfgJSON, &c); err != nil {
		return fmt.Errorf("the config of the servers: %w", err)
	}
	var open []string
	for name, server := range c.Apps.HTTP.Servers {
		limited := len(server.Wrappers) > 0 && server.Wrappers[0].Wrapper == hot_path.ConnectionLimitsWrapper
		seen := slices.ContainsFunc(server.Routes, isFrontRoute)
		if !limited || !seen || server.EarlyData == nil || *server.EarlyData {
			open = append(open, name)
		}
	}
	if len(open) == 0 {
		return nil
	}
	sort.Strings(open)
	return fmt.Errorf("another module of this build took the limits of connections off a server or allowed QUIC 0-RTT there: %s", strings.Join(open, ", "))
}

// limitConns puts the wrapper of the hot path in front of a server's wrappers, and its
// handler for requests seen in front of its routes. It sits before TLS (ADR-0003), so a
// refused connection costs no handshake: Caddy runs what stands before the tls placeholder
// below TLS, and adds the placeholder at the front when there is none, so it is written out
// here. With proxy_protocol in the list the address is the proxy's at this point: reading
// the header earlier would block the accept loop on any client that sends nothing.
func limitConns(server map[string]any) {
	wrappers, _ := server["listener_wrappers"].([]any)
	proxied, hasTLS := false, false
	for _, w := range wrappers {
		m, _ := w.(map[string]any)
		switch m["wrapper"] {
		case "proxy_protocol":
			proxied = true
		case "tls":
			hasTLS = true
		}
	}
	mine := map[string]any{"wrapper": hot_path.ConnectionLimitsWrapper}
	if proxied {
		mine["proxied"] = true
	}
	out := []any{mine}
	if !hasTLS {
		out = append(out, map[string]any{"wrapper": "tls"})
	}
	server["listener_wrappers"] = append(out, wrappers...)
	putInFront(server, hot_path.RequestSeenRoute())
}

func putInFront(server, route map[string]any) {
	routes, _ := server["routes"].([]any)
	server["routes"] = append([]any{route}, routes...)
}

// isFrontRoute reports whether route is one that HardenServers puts in front of a server.
func isFrontRoute(route any) bool {
	return reflect.DeepEqual(route, any(hot_path.RequestSeenRoute())) || reflect.DeepEqual(route, any(hot_path.HideServerHeadersRoute()))
}

// writeOutRedirects adds the server that Caddy creates for its HTTP to HTTPS redirects. It
// would take no wrappers, so it is written out with the port it would have, and Caddy puts
// the redirects into it.
func writeOutRedirects(h, servers map[string]any) {
	for _, addr := range redirectListeners(h, servers) {
		name := redirectServer
		for i := 2; servers[name] != nil; i++ {
			name = fmt.Sprintf("%s_%d", redirectServer, i)
		}
		servers[name] = map[string]any{"listen": []any{addr}}
	}
}

// redirectListeners returns the addresses of the redirects Caddy will add: the
// hosts of servers with automatic HTTPS at the HTTP port, when no server listens
// there yet.
func redirectListeners(h, servers map[string]any) []string {
	httpPort := portOf(h["http_port"], 80)
	taken, want := map[string]bool{}, map[string]bool{}
	for _, s := range servers {
		server, _ := s.(map[string]any)
		listen, _ := server["listen"].([]any)
		auto, _ := server["automatic_https"].(map[string]any)
		off := auto["disable"] == true || auto["disable_redirects"] == true
		for _, l := range listen {
			addr, _ := l.(string)
			host, port, ok := splitListen(addr)
			if !ok {
				continue
			}
			taken[host+":"+port] = true
			if !off && port != httpPort && hasHost(server) {
				want[host+":"+httpPort] = true
			}
		}
	}
	var out []string
	for a := range want {
		if !taken[a] {
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return out
}

func portOf(v any, def int) string {
	if n, ok := v.(float64); ok && n > 0 {
		return fmt.Sprint(int(n))
	}
	return fmt.Sprint(def)
}

// splitListen reads a listen address of a server: plain tcp only.
func splitListen(addr string) (host, port string, ok bool) {
	if strings.Contains(addr, "/") {
		return "", "", false
	}
	host, port, err := net.SplitHostPort(addr)
	return host, port, err == nil
}

// hasHost reports a route with a host matcher: without a name Caddy has no
// certificate to manage and adds no redirect.
func hasHost(server map[string]any) bool {
	routes, _ := server["routes"].([]any)
	for _, r := range routes {
		rm, _ := r.(map[string]any)
		sets, _ := rm["match"].([]any)
		for _, set := range sets {
			if sm, _ := set.(map[string]any); sm["host"] != nil {
				return true
			}
		}
	}
	return false
}
