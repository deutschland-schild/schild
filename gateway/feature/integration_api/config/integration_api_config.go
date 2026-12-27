// Package config is what an operator can set for the integration API: the JSON of the
// Caddy module schild.integration_api, its defaults and its checks. It imports nothing of
// the integration API, so the module and the service can both use it.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package config

import (
	"net/netip"
	"regexp"
	"slices"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/gateway/internal/lib/config_defaults"
)

// IntegrationAPIConfig is the API for the portal of a hoster or an agency (MVP-35, D107,
// contracts/api/integration.openapi.yaml), on a listener of its own. Off by default. In the Caddyfile it is the
// block integration_api of the global option schild, in Caddy's JSON
//
//	apps.schild.modules.integration_api
//
// Portal keys are no setting: `schild portal add` makes
// them on the host, and they are stored hashed. A change needs a reload.
type IntegrationAPIConfig struct {
	Enabled bool `json:"enabled" caddyfile:"switch"`
	// Listen is IP:port: loopback, or a private or shared (100.64.0.0/10)
	// address, which needs TLS.
	Listen string `json:"listen" caddyfile:"argument"`
	// AllowedHosts are the names the portal may call the listener by
	// (Host header and TLS server name), besides its address.
	AllowedHosts []string `json:"allowed_hosts"`
	// TLS is the certificate of a listener that is not on loopback.
	TLS TLSConfig `json:"tls"`
	// RequestsPerMinutePerKey and MaxConcurrentPerKey hold per portal key and per
	// session.
	RequestsPerMinutePerKey int `json:"requests_per_minute_per_key"`
	MaxConcurrentPerKey     int `json:"max_concurrent_per_key"`
	// SessionsPerMinutePerKey a portal key may open.
	SessionsPerMinutePerKey int `json:"sessions_per_minute_per_key"`
	// WritesPerHourPerWebsite are the changes of one website; WritesPerHour
	// those of all portals together. Every exception builds the rules again.
	WritesPerHourPerWebsite int `json:"writes_per_hour_per_website"`
	WritesPerHour           int `json:"writes_per_hour"`
	// MaxConcurrent bounds the calls of all portals in flight, so the
	// dashboard of the operator stays usable under a flood of portal calls.
	MaxConcurrent int `json:"max_concurrent"`
}

// TLSConfig names the certificate files of the listener. They are read at a start and a
// reload; `schild reload --force` takes over a new certificate.
type TLSConfig struct {
	CertFile string `json:"cert_file" caddyfile:"argument"`
	KeyFile  string `json:"key_file" caddyfile:"argument"`
}

// On reports whether both files are named.
func (t TLSConfig) On() bool { return t.CertFile != "" && t.KeyFile != "" }

// defaultListen is the listener without a setting.
const defaultListen = "127.0.0.1:8790"

// Loopback reports whether the listener is on loopback.
func (c *IntegrationAPIConfig) Loopback() bool {
	ap, err := netip.ParseAddrPort(c.Listen)
	return err == nil && ap.Addr().Unmap().IsLoopback()
}

// SetDefaults fills in what is not set.
func (c *IntegrationAPIConfig) SetDefaults() {
	config_defaults.SetIfZero(&c.Listen, defaultListen)
	config_defaults.SetIfZero(&c.RequestsPerMinutePerKey, 600)
	config_defaults.SetIfZero(&c.MaxConcurrentPerKey, 8)
	config_defaults.SetIfZero(&c.SessionsPerMinutePerKey, 600)
	config_defaults.SetIfZero(&c.WritesPerHourPerWebsite, 60)
	config_defaults.SetIfZero(&c.WritesPerHour, 600)
	config_defaults.SetIfZero(&c.MaxConcurrent, 32)
}

// Check refuses settings the API must not run with: it is called by the backend of a
// portal, never by a browser and never from the internet. Call it after SetDefaults.
// That no other listener has its address is a check of the core, which knows them all.
func (c *IntegrationAPIConfig) Check() error {
	if err := c.checkLimits(); err != nil {
		return err
	}
	if (c.TLS.CertFile == "") != (c.TLS.KeyFile == "") {
		return invalid("tls", "a certificate and its key belong together: tls <cert_file> <key_file>")
	}
	if !c.Enabled {
		return nil
	}
	ap, err := netip.ParseAddrPort(c.Listen)
	if err != nil || ap.Port() == 0 {
		return invalid("listen", "%q is not an IP address and a port (IP:port)", c.Listen)
	}
	addr := ap.Addr().Unmap()
	if addr.IsUnspecified() || !privateAddress(addr) {
		return invalid("listen", "%s is no loopback, private or shared (100.64.0.0/10) address: the integration API is for the backend of a portal on a private network, never for the internet", c.Listen)
	}
	if !addr.IsLoopback() && !c.TLS.On() {
		return invalid("listen", "%s is not on loopback and needs a certificate (tls <cert_file> <key_file>): portal keys and sessions never travel in plain text", c.Listen)
	}
	return nil
}

// checkLimits checks each value on its own, also while the API is off.
func (c *IntegrationAPIConfig) checkLimits() error {
	if !address.MatchString(c.Listen) {
		return invalid("listen", "%q is not an IP address and a port (IP:port)", c.Listen)
	}
	if len(c.AllowedHosts) > 8 {
		return invalid("allowed_hosts", "more than 8")
	}
	for i, h := range c.AllowedHosts {
		if len(h) > 253 || !hostName.MatchString(h) {
			return invalid("allowed_hosts", "%q is no host name (lower case, no port)", h)
		}
		if slices.Contains(c.AllowedHosts[:i], h) {
			return invalid("allowed_hosts", "%q is twice in the list", h)
		}
	}
	for _, p := range []struct{ key, path string }{
		{"tls.cert_file", c.TLS.CertFile},
		{"tls.key_file", c.TLS.KeyFile},
	} {
		if p.path != "" && !absolutePath.MatchString(p.path) {
			return invalid(p.key, "%q is not an absolute path of letters, digits and ._/-", p.path)
		}
	}
	for _, n := range []struct {
		key        string
		value, max int
	}{
		{"requests_per_minute_per_key", c.RequestsPerMinutePerKey, 6000},
		{"max_concurrent_per_key", c.MaxConcurrentPerKey, 64},
		{"sessions_per_minute_per_key", c.SessionsPerMinutePerKey, 6000},
		{"writes_per_hour_per_website", c.WritesPerHourPerWebsite, 3600},
		{"writes_per_hour", c.WritesPerHour, 36000},
		{"max_concurrent", c.MaxConcurrent, 256},
	} {
		if n.value < 1 || n.value > n.max {
			return invalid(n.key, "%d is not between 1 and %d", n.value, n.max)
		}
	}
	return nil
}

var (
	address      = regexp.MustCompile(`^([0-9]{1,3}(\.[0-9]{1,3}){3}|\[[0-9A-Fa-f:]+\]):[0-9]{1,5}$`)
	hostName     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	absolutePath = regexp.MustCompile(`^/[A-Za-z0-9._/-]{0,511}$`)
)

// sharedAddressSpace is 100.64.0.0/10 (RFC 6598): overlay networks hand out these
// addresses (Tailscale, NetBird), so a portal may reach the API there.
var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

// privateAddress: a private, shared, loopback or link-local address.
func privateAddress(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || sharedAddressSpace.Contains(a)
}

func invalid(key, format string, args ...any) error {
	return contract.Errf(contract.CodeConfig, "integration_api."+key+": "+format, args...)
}
