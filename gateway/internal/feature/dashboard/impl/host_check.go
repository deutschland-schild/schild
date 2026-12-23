package impl

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
)

// allowedHostsKey is the setting the refusal names.
const allowedHostsKey = "dashboard.allowed_hosts"

// checkHost refuses requests for a host name the dashboard does not know.
// The health paths stay open for probes that send any name.
func (s *DashboardService) checkHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" || s.hostAllowed(r.Host) {
			next.ServeHTTP(w, r)
			return
		}
		name := hostName(r.Host)
		if len(name) > 80 {
			name = name[:80]
		}
		if s.log != nil {
			ratelog.Warn(s.log, "dashboard: request for a host name that is not allowed refused", "host", name, "config_key", allowedHostsKey)
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprintf(w, "schild dashboard: the host name %q is not allowed here.\n\n"+
			"Open the dashboard with localhost or the IP address of this server, or add the name to %s in the JSON config of Caddy (apps.schild.modules) and load it with schild reload --config FILE:\n\n"+
			"\"dashboard\": {\"allowed_hosts\": [%q]}\n", name, allowedHostsKey, name)
	})
}

// hostAllowed is the Host check of the dashboard (FEAT-12). It stops DNS
// rebinding: a page on a foreign name that resolves to the dashboard's
// address would otherwise be the same origin for the browser. Allowed are
// localhost, every IP address (an address cannot be rebound: the browser's
// origin is then the dashboard itself, also behind a port mapping), the host
// of dashboard.listen and the names of dashboard.allowed_hosts. A request
// without Host (HTTP/1.0, no browser) passes.
func (s *DashboardService) hostAllowed(hostport string) bool {
	host := hostName(hostport)
	if host == "" || host == "localhost" {
		return true
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	if s.listenAddress != "" && host == hostName(s.listenAddress) {
		return true
	}
	return slices.ContainsFunc(s.settings.AllowedHosts, func(allowed string) bool { return host == hostName(allowed) })
}

// hostName is the host of a Host header or listen address: without port,
// brackets and trailing dot, in lower case.
func hostName(hostport string) string {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
}

func loopbackHost(hostport string) bool {
	host := hostName(hostport)
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}
