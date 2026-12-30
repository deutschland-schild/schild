package caddy_config

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// listenServer is what of a server decides which sockets Caddy opens for it.
type listenServer struct {
	Listen          []string   `json:"listen"`
	Protocols       []string   `json:"protocols"`
	ListenProtocols [][]string `json:"listen_protocols"`
	// TLSPolicies is nil without the key: Caddy tells no policy from an
	// empty list of them.
	TLSPolicies *[]json.RawMessage `json:"tls_connection_policies,omitempty"`
	AutoHTTPS   struct {
		Disable bool     `json:"disable"`
		Skip    []string `json:"skip"`
	} `json:"automatic_https"`
	Routes []struct {
		Match []struct {
			Host []string `json:"host"`
		} `json:"match"`
	} `json:"routes"`
}

// ListenAddresses returns the sockets Caddy opens for the servers of a
// config, one entry per address and transport, sorted: the address for TCP,
// the address with " (HTTP/3)" for UDP.
//
// It follows Caddy 2.11 (caddyhttp: App.Start and automaticHTTPSPhase1). A
// server speaks TLS on every port but the HTTP port, when it has a TLS
// connection policy. Without TLS it has no HTTP/3 and so no UDP socket,
// whatever its protocols say, and it has a TCP socket for h1 and h2c only.
// So the server of the HTTP port counts the same with and without the
// options of a "servers" block: the one schild writes out for Caddy's
// redirects has none, the one of an http:// block has them.
//
// A load of the dynamic routes compares them and refuses a change. `schild
// reload` takes one: Caddy ends the servers of a config that cannot open a
// port.
func ListenAddresses(cfgJSON []byte) ([]string, error) {
	var c struct {
		Apps struct {
			HTTP struct {
				HTTPPort  uint                    `json:"http_port"`
				HTTPSPort uint                    `json:"https_port"`
				Servers   map[string]listenServer `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(cfgJSON, &c); err != nil {
		return nil, fmt.Errorf("caddyfile: adapted config: %w", err)
	}
	httpPort, httpsPort := c.Apps.HTTP.HTTPPort, c.Apps.HTTP.HTTPSPort
	if httpPort == 0 {
		httpPort = caddyhttp.DefaultHTTPPort
	}
	if httpsPort == 0 {
		httpsPort = caddyhttp.DefaultHTTPSPort
	}
	seen := map[string]bool{}
	for _, s := range c.Apps.HTTP.Servers {
		addrs := make([]caddy.NetworkAddress, len(s.Listen))
		for i, l := range s.Listen {
			a, err := caddy.ParseNetworkAddress(l)
			if err != nil {
				return nil, fmt.Errorf("caddyfile: listen address %q: %w", l, err)
			}
			addrs[i] = a
		}
		policy := s.hasTLSPolicy(addrs, httpPort, httpsPort)
		for i, a := range addrs {
			var of []string
			if i < len(s.ListenProtocols) {
				of = s.ListenProtocols[i]
			}
			protocols := s.protocolsOf(of)
			h1, h2, h2c, h3 := slices.Contains(protocols, "h1"), slices.Contains(protocols, "h2"), slices.Contains(protocols, "h2c"), slices.Contains(protocols, "h3")
			// One entry for a range, unless the HTTP port lies in it: that
			// port alone has no TLS.
			ports := []caddy.NetworkAddress{a}
			if a.PortRangeSize() > 1 && a.StartPort <= httpPort && httpPort <= a.EndPort {
				ports = a.Expand()
			}
			for _, p := range ports {
				useTLS := policy && p.StartPort != httpPort
				if h1 || h2 && useTLS || h2c {
					seen[p.String()] = true
				}
				if h3 && useTLS && !p.IsUnixNetwork() {
					seen[strings.Replace(p.String(), "tcp/", "", 1)+" (HTTP/3)"] = true
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

// ListenConfig is what ListenAddresses reads, of an HTTP app that Caddy has provisioned.
// Automatic HTTPS has added its servers and TLS policies by then.
func ListenConfig(app *caddyhttp.App) ([]byte, error) {
	servers := map[string]listenServer{}
	for name, s := range app.Servers {
		policies := make([]json.RawMessage, len(s.TLSConnPolicies))
		for i := range policies {
			policies[i] = json.RawMessage("{}") // only their number counts
		}
		servers[name] = listenServer{Listen: s.Listen, Protocols: s.Protocols, ListenProtocols: s.ListenProtocols, TLSPolicies: &policies}
	}
	return json.Marshal(map[string]any{"apps": map[string]any{"http": map[string]any{"http_port": app.HTTPPort, "https_port": app.HTTPSPort, "servers": servers}}})
}

// SiteListenerOn returns the TCP address of a site in cfgJSON that takes the
// connections of the listener addr (host:port) as well, "" for none. The
// sites of a wildcard address take those of every host.
func SiteListenerOn(cfgJSON []byte, addr string) (string, error) {
	own, err := caddy.ParseNetworkAddress(addr)
	if err != nil {
		return "", err
	}
	all, err := ListenAddresses(cfgJSON)
	if err != nil {
		return "", err
	}
	for _, l := range all {
		site, err := caddy.ParseNetworkAddress(l)
		if err != nil || !strings.HasPrefix(site.Network, "tcp") {
			continue // HTTP/3 or a unix socket
		}
		if own.StartPort == 0 || own.StartPort < site.StartPort || own.StartPort > site.EndPort {
			continue
		}
		if anyHost(own.Host) || anyHost(site.Host) || loopbackName(own.Host) == loopbackName(site.Host) {
			return site.JoinHostPort(own.StartPort - site.StartPort), nil
		}
	}
	return "", nil
}

func anyHost(host string) bool {
	ip, err := netip.ParseAddr(host)
	return host == "" || err == nil && ip.IsUnspecified()
}

// loopbackName is host, with localhost as the address it stands for.
func loopbackName(host string) string {
	if strings.EqualFold(host, "localhost") {
		return "127.0.0.1"
	}
	return host
}

// protocolsOf returns the protocols of a listen address, of being its entry
// in listen_protocols: none takes those of the server, and so does an empty
// name in it, next to the names it has.
func (s listenServer) protocolsOf(of []string) []string {
	server := s.Protocols
	if len(server) == 0 {
		server = []string{"h1", "h2", "h3"} // Caddy's default
	}
	if len(of) == 0 {
		return server
	}
	if slices.Contains(of, "") {
		return append(slices.Clone(of), server...)
	}
	return of
}

// hasTLSPolicy reports whether the server has a TLS connection policy once
// Caddy provisioned it: one of the config, or the one automatic HTTPS adds.
// It adds one to a server that listens on the HTTPS port only, and to a
// server with a host it does not skip. It adds none when it is off for the
// server, when the server listens on the HTTP port only, and when the config
// has an empty list of policies.
func (s listenServer) hasTLSPolicy(addrs []caddy.NetworkAddress, httpPort, httpsPort uint) bool {
	if s.TLSPolicies != nil {
		return len(*s.TLSPolicies) > 0
	}
	// only reports that no address has a port other than port.
	only := func(port uint) bool {
		for _, a := range addrs {
			if port < a.StartPort || port > a.EndPort {
				return false
			}
		}
		return true
	}
	if s.AutoHTTPS.Disable || only(httpPort) {
		return false
	}
	if only(httpsPort) {
		return true
	}
	for _, r := range s.Routes {
		for _, m := range r.Match {
			for _, h := range m.Host {
				if !slices.Contains(s.AutoHTTPS.Skip, h) {
					return true
				}
			}
		}
	}
	return false
}
