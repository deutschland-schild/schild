package caddymodule

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

// The limit of open connections (ADR-0003) sits in a listener wrapper before TLS, on
// every server of the config, so a refused connection costs no handshake.

// limitConns puts the wrapper of the hot path in front of a server's wrappers, and its handler for requests seen in
// front of its routes. Caddy runs what
// stands before the tls placeholder below TLS, and adds the placeholder at the
// front when there is none, so it is written out here. With proxy_protocol in the
// list the address is the proxy's at this point: reading the header earlier would
// block the accept loop on any client that sends nothing.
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
	routes, _ := server["routes"].([]any)
	server["routes"] = append([]any{map[string]any{"handle": []any{map[string]any{"handler": hot_path.RequestSeenHandler}}}}, routes...)
}

// limitAllConns adds the wrapper to every server of an adapted Caddyfile. The
// server Caddy creates for its HTTP to HTTPS redirects takes no wrappers, so it is
// written out with the port it would have, and Caddy puts the redirects into it.
func limitAllConns(m map[string]any) {
	apps, _ := m["apps"].(map[string]any)
	h, _ := apps["http"].(map[string]any)
	servers, _ := h["servers"].(map[string]any)
	if len(servers) == 0 {
		return
	}
	for _, addr := range redirectListeners(h, servers) {
		name := "schild_redirects"
		for i := 2; servers[name] != nil; i++ {
			name = fmt.Sprintf("schild_redirects_%d", i)
		}
		servers[name] = map[string]any{"listen": []any{addr}}
	}
	for _, s := range servers {
		if server, ok := s.(map[string]any); ok {
			limitConns(server)
		}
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
