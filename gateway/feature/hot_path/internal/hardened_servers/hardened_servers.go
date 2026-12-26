// Package hardened_servers puts what schild needs in front of every server of a config of Caddy,
// and checks that it is still there after the other modules.
package hardened_servers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
)

// redirectServer is the start of the name of a server that writeOutRedirects adds.
const redirectServer = "schild_redirects"

// ConnectionLimitsWrapper is the Caddy module that wraps the listener of every server, with the
// limits of connections. An operator never writes it.
const ConnectionLimitsWrapper = "schild_conns"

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
		routes, _ := server["routes"].([]any)
		server["routes"] = append(frontRoutes(hideServerHeaders), routes...)
	}
}

// CheckHardenedServers refuses a config with a server that HardenServers has not seen, or
// that another module changed back. hideServerHeaders is that of HardenServers.
func CheckHardenedServers(cfgJSON []byte, hideServerHeaders bool) error {
	var c struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Wrappers  []listenerWrapper `json:"listener_wrappers"`
					Routes    []any             `json:"routes"`
					EarlyData *bool             `json:"allow_0rtt"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(cfgJSON, &c); err != nil {
		return fmt.Errorf("the config of the servers: %w", err)
	}
	front := frontRoutes(hideServerHeaders)
	var changed []string
	for name, server := range c.Apps.HTTP.Servers {
		switch {
		case !limitsConnections(server.Wrappers):
			changed = append(changed, name+" (the limits of connections do not come first)")
		case len(server.Routes) < len(front) || !reflect.DeepEqual(server.Routes[:len(front)], front):
			changed = append(changed, name+" (the first routes are not those of schild, which tell the limits of connections of a request and hide Server and Via)")
		case server.EarlyData == nil || *server.EarlyData:
			changed = append(changed, name+" (it allows QUIC 0-RTT)")
		}
	}
	if len(changed) == 0 {
		return nil
	}
	sort.Strings(changed)
	return fmt.Errorf("another module of this build changed what schild puts in front of a server: %s", strings.Join(changed, ", "))
}

// listenerWrapper is what the check reads of a wrapper around the listener of a server.
type listenerWrapper struct {
	Wrapper string `json:"wrapper"`
	Proxied bool   `json:"proxied"`
}

// limitsConnections reports whether the limits of connections come first, and take the
// address of a connection for a proxy's exactly when the server reads the proxy protocol.
func limitsConnections(wrappers []listenerWrapper) bool {
	proxied := slices.ContainsFunc(wrappers, func(w listenerWrapper) bool { return w.Wrapper == "proxy_protocol" })
	return len(wrappers) > 0 && wrappers[0] == listenerWrapper{Wrapper: ConnectionLimitsWrapper, Proxied: proxied}
}

// frontRoutes are the routes every server begins with after HardenServers.
func frontRoutes(hideServerHeaders bool) []any {
	if hideServerHeaders {
		return []any{hot_path.HideServerHeadersRoute(), hot_path.RequestSeenRoute()}
	}
	return []any{hot_path.RequestSeenRoute()}
}

// limitConns puts the wrapper of the hot path in front of a server's wrappers. It sits
// before TLS (ADR-0003), so a refused connection costs no handshake: Caddy runs what stands
// before the tls placeholder below TLS, and adds the placeholder at the front when there is
// none, so it is written out here. With proxy_protocol in the list the address is the
// proxy's at this point: reading the header earlier would block the accept loop on any
// client that sends nothing.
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
	mine := map[string]any{"wrapper": ConnectionLimitsWrapper}
	if proxied {
		mine["proxied"] = true
	}
	out := []any{mine}
	if !hasTLS {
		out = append(out, map[string]any{"wrapper": "tls"})
	}
	server["listener_wrappers"] = append(out, wrappers...)
}

// AsOperatorWrote is the config without what HardenServers adds to it, and its servers in
// the form contract/ingress reads (json.Number). A finding names the place of a route in
// its server, and the operator counts the routes of the Caddyfile. A server that has only
// the routes of HardenServers stays: its name says nothing about what else is in it, and an
// operator can give a server any name.
func AsOperatorWrote(cfgJSON []byte) (servers map[string]any, without []byte, err error) {
	var c map[string]any
	dec := json.NewDecoder(bytes.NewReader(cfgJSON))
	dec.UseNumber()
	if err := dec.Decode(&c); err != nil {
		return nil, nil, fmt.Errorf("caddyfile: adapted config: %w", err)
	}
	apps, _ := c["apps"].(map[string]any)
	h, _ := apps["http"].(map[string]any)
	servers, _ = h["servers"].(map[string]any)
	for _, s := range servers {
		server, _ := s.(map[string]any)
		if routes, _ := server["routes"].([]any); len(routes) > 0 {
			server["routes"] = slices.DeleteFunc(routes, isFrontRoute)
		}
	}
	without, err = json.Marshal(c)
	return servers, without, err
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
