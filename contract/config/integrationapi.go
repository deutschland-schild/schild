package config

import (
	"net/netip"
	"regexp"

	"github.com/deutschland-schild/schild/contract"
)

// IntegrationAPI is the API for the portal of a hoster or an agency
// (MVP-35, D107, contracts/api/integration.openapi.yaml), on its own
// listener: no route of the dashboard or the agent API is served there, and
// no token of one is accepted on another. Off by default. Portal keys never
// appear in schild.yaml; they are created on the host (`schild portal add`)
// and stored hashed.
type IntegrationAPI struct {
	Enabled bool `json:"enabled"`
	// Listen is IP:port: loopback, or a private or shared (100.64.0.0/10)
	// address, which needs TLS.
	Listen string `json:"listen"`
	// AllowedHosts are the names the portal may call the listener by
	// (Host header and TLS server name), besides its address.
	AllowedHosts []string `json:"allowed_hosts"`
	// TLS is the certificate of a listener that is not on loopback.
	TLS IntegrationTLS `json:"tls"`
	// RequestsPerMinute and MaxConcurrent hold per portal key and per
	// session.
	RequestsPerMinute int `json:"requests_per_minute"`
	MaxConcurrent     int `json:"max_concurrent"`
	// SessionsPerMinute a portal key may open.
	SessionsPerMinute int `json:"sessions_per_minute"`
	// WritesPerHour are the changes of one website; GatewayWritesPerHour
	// those of all portals together. Every exception builds the rules again.
	WritesPerHour        int `json:"writes_per_hour"`
	GatewayWritesPerHour int `json:"gateway_writes_per_hour"`
	// MaxConcurrentTotal bounds the calls of all portals in flight, so the
	// dashboard of the operator stays usable under a flood of portal calls.
	MaxConcurrentTotal int `json:"max_concurrent_total"`
}

// IntegrationTLS names the certificate files of the listener.
type IntegrationTLS struct {
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
}

// On reports whether both files are named.
func (t IntegrationTLS) On() bool { return t.CertFile != "" && t.KeyFile != "" }

// DefaultIntegrationAPIListen is the loopback listener of the integration API.
const DefaultIntegrationAPIListen = "127.0.0.1:8790"

func (a *IntegrationAPI) defaults() {
	orStr(&a.Listen, DefaultIntegrationAPIListen)
	orInt(&a.RequestsPerMinute, 600)
	orInt(&a.MaxConcurrent, 8)
	orInt(&a.SessionsPerMinute, 600)
	orInt(&a.WritesPerHour, 60)
	orInt(&a.GatewayWritesPerHour, 600)
	orInt(&a.MaxConcurrentTotal, 32)
}

var integrationHostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// IntegrationLoopback reports whether the listener is on loopback.
func (a *IntegrationAPI) Loopback() bool {
	ap, err := netip.ParseAddrPort(a.Listen)
	return err == nil && ap.Addr().Unmap().IsLoopback()
}

// checkIntegrationAPI: the listener is its own, on loopback or a private
// address, and anything but loopback has TLS. The API is called by the
// backend of a portal, never by a browser and never from the internet.
func (s *Site) checkIntegrationAPI() error {
	a := &s.IntegrationAPI
	if (a.TLS.CertFile == "") != (a.TLS.KeyFile == "") {
		return contract.Errf(contract.CodeConfig, "integration_api.tls: cert_file and key_file belong together")
	}
	for _, h := range a.AllowedHosts {
		if len(h) > 253 || !integrationHostRe.MatchString(h) {
			return contract.Errf(contract.CodeConfig, "integration_api.allowed_hosts: %q is no host name (lower case, no port)", h)
		}
	}
	if !a.Enabled {
		return nil
	}
	ap, err := netip.ParseAddrPort(a.Listen)
	if err != nil || ap.Port() == 0 {
		return contract.Errf(contract.CodeConfig, "integration_api.listen %q: an IP address and a port (IP:port)", a.Listen)
	}
	if l := ap.String(); l == s.Listen.Dashboard || l == s.Listen.Metrics || (s.Listen.Health != "" && (l == s.Listen.Health || a.Listen == s.Listen.Health)) || l == s.AgentAPI.Listen || a.Listen == s.Listen.Dashboard || a.Listen == s.Listen.Metrics || a.Listen == s.AgentAPI.Listen {
		return contract.Errf(contract.CodeConfig, "integration_api.listen %s equals listen.dashboard, listen.metrics, listen.health or agent_api.listen: the integration API has a listener of its own", a.Listen)
	}
	if s.Cluster.Enabled && a.Listen == s.Cluster.Listen {
		return contract.Errf(contract.CodeConfig, "integration_api.listen %s equals cluster.listen", a.Listen)
	}
	addr := ap.Addr().Unmap()
	if addr.IsUnspecified() || !privateAddr(addr) {
		return contract.Errf(contract.CodeConfig, "integration_api.listen %s is no loopback, private or shared (100.64.0.0/10) address: the integration API is for the backend of a portal on a private network, never for the internet", a.Listen)
	}
	if !addr.IsLoopback() && !a.TLS.On() {
		return contract.Errf(contract.CodeConfig, "integration_api.listen %s is not on loopback and needs integration_api.tls (cert_file, key_file): portal keys and sessions never travel in plain text", a.Listen)
	}
	return nil
}
