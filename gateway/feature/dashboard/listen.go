package dashboard

import (
	"net"
	"net/netip"
)

// Listener is where the dashboard listens, for those that check addresses or open it.
type Listener struct {
	Enabled           bool // false: nobody listens on Address
	Address           string
	CertFile, KeyFile string
}

// TLS reports whether the listener has a certificate.
func (l Listener) TLS() bool { return l.CertFile != "" && l.KeyFile != "" }

// ReadsListener is the factory of the dashboard, for a command that runs next to the gateway.
type ReadsListener interface {
	// ReadListener returns where the dashboard listens by the config at path. Settings the
	// module refuses are an error.
	ReadListener(path string) (Listener, error)
}

// URL is the address to open for a dashboard listen address as seen
// from the host itself: a wildcard or empty host becomes loopback.
func URL(addr string, tlsOn bool) string {
	scheme := "http://"
	if tlsOn {
		scheme = "https://"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return scheme + addr
	}
	if ip, err := netip.ParseAddr(host); host == "" || (err == nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return scheme + net.JoinHostPort(host, port)
}
