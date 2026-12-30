// Package config is what an operator can set for the dashboard: the JSON of the Caddy
// module schild.dashboard, its defaults and its checks. It imports nothing of the
// dashboard.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package config

import (
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
)

// DashboardConfig says where the dashboard listens and who may open it (FEAT-12). In the Caddyfile it is the
// block dashboard of the global option schild, in Caddy's JSON
//
//	apps.schild.modules.dashboard
//
// A change needs a reload.
type DashboardConfig struct {
	// Enabled false: nobody listens. The agent API still has the pages.
	Enabled *bool  `json:"enabled" caddyfile:"switch"`
	Listen  string `json:"listen" caddyfile:"argument"`
	// SessionTTL is how long a sign-in lasts.
	SessionTTL caddy.Duration `json:"session_ttl"`
	// AllowedHosts are further host names under which the dashboard is opened.
	// localhost, IP addresses and the host of Listen need no entry.
	AllowedHosts []string `json:"allowed_hosts"`
	// TLS is required when Listen is not on loopback. 0.0.0.0 and [::] are for a
	// container, and the start checks them (internal.CheckListener).
	TLS DashboardTLS `json:"tls"`
}

// DashboardTLS names the certificate files of the listener.
type DashboardTLS struct {
	CertFile string `json:"cert_file" caddyfile:"argument"`
	KeyFile  string `json:"key_file" caddyfile:"argument"`
}

// Defaults of what is not set.
const (
	defaultListen     = "127.0.0.1:8788"
	DefaultSessionTTL = 12 * time.Hour
)

// On reports whether both files are named.
func (t DashboardTLS) On() bool { return t.CertFile != "" && t.KeyFile != "" }

// SetDefaults fills in what is not set.
func (d *DashboardConfig) SetDefaults() {
	if d.Enabled == nil {
		on := true
		d.Enabled = &on
	}
	if d.Listen == "" {
		d.Listen = defaultListen
	}
	if d.SessionTTL == 0 {
		d.SessionTTL = caddy.Duration(DefaultSessionTTL)
	}
}

// Check refuses settings that no dashboard can run with. Call it after SetDefaults.
func (d *DashboardConfig) Check() error {
	if !hostPort.MatchString(d.Listen) {
		return invalid("listen", "%q is not host:port", d.Listen)
	}
	if err := duration_settings.Check(d.SessionTTL, time.Second, 5*time.Minute, duration_settings.Day); err != nil {
		return invalid("session_ttl", "%v", err)
	}
	if len(d.AllowedHosts) > 32 {
		return invalid("allowed_hosts", "more than 32")
	}
	for i, h := range d.AllowedHosts {
		if len(h) > 253 || !hostName.MatchString(h) {
			return invalid("allowed_hosts", "%q is no host name (without scheme, port, path or wildcard)", h)
		}
		if slices.Contains(d.AllowedHosts[:i], h) {
			return invalid("allowed_hosts", "%q is twice in the list", h)
		}
	}
	for _, f := range []struct{ key, path string }{{"tls.cert_file", d.TLS.CertFile}, {"tls.key_file", d.TLS.KeyFile}} {
		if f.path != "" && !absolutePath.MatchString(f.path) {
			return invalid(f.key, "%q is not an absolute path of letters, digits and ._/-", f.path)
		}
	}
	if (d.TLS.CertFile == "") != (d.TLS.KeyFile == "") {
		return invalid("tls", "a certificate and its key belong together: tls <cert_file> <key_file>")
	}
	if !*d.Enabled || d.TLS.On() || loopbackOrEveryInterface(d.Listen) {
		return nil
	}
	return invalid("listen", "%s is not on loopback and needs a certificate (tls <cert_file> <key_file>): dashboard sessions never travel in plain text", d.Listen)
}

var (
	hostPort     = regexp.MustCompile(`^([A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])?:[0-9]{1,5}$`)
	hostName     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62})?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62})?)*$`)
	absolutePath = regexp.MustCompile(`^/[A-Za-z0-9._/-]{0,511}$`)
)

func loopbackOrEveryInterface(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" || strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsUnspecified()
}

func invalid(key, format string, args ...any) error {
	return contract.Errf(contract.CodeConfig, "dashboard."+key+": "+format, args...)
}
