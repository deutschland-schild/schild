package dashboard

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"

	"github.com/deutschland-schild/schild/contract/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/lib/listenaddr"
)

// Listener is where the dashboard listens, for those that check addresses or open it.
type Listener struct {
	Enabled           bool // false: nobody listens on Address
	Address           string
	CertFile, KeyFile string
}

// TLS reports whether the listener has a certificate.
func (l Listener) TLS() bool { return l.CertFile != "" && l.KeyFile != "" }

// HasListener is the dashboard at work, and its factory before anything is built: the
// core checks the address of a config that may still be refused.
type HasListener interface {
	Listener() Listener
}

// ReadsListener is the factory of the dashboard, for a command that runs next to the gateway.
type ReadsListener interface {
	// ListenerInFile is where the dashboard listens by the config at path. Settings the
	// module refuses are an error.
	ListenerInFile(path string) (Listener, error)
}

// NoListener is a dashboard that listens nowhere. It stands for the module in a build
// without it.
var NoListener HasListener = noListener{}

type noListener struct{}

func (noListener) Listener() Listener { return Listener{} }

// CertFileKey is the setting a refusal of the certificate names.
const CertFileKey = "dashboard.tls.cert_file"

// AnyInterfaceEnv allows plain HTTP on every interface (ADR-0007).
const AnyInterfaceEnv = "SCHILD_DASHBOARD_ANY_INTERFACE"

// ExposedMsg says what a plain-HTTP dashboard outside loopback means.
// Actions there ask for no further password (FEAT-01), so the session and the way
// to the port are all that stands in front of them.
const ExposedMsg = "the dashboard is not on loopback: everybody who reaches this port can try to log in, and a logged-in session can use every action without a further password. Set dashboard.listen to 127.0.0.1 and reach it with ssh -L, or restrict the port to a VPN"

// ExposedTLSMsg is the startup warning when a non-loopback dashboard
// serves TLS (ADR-0007): transport is encrypted, but anyone reaching the port can
// still attempt a login, so the port should stay restricted to a VPN.
const ExposedTLSMsg = "the dashboard is not on loopback (TLS active): everybody who reaches this port can try to log in, and a logged-in session can use every action without a further password. Restrict the port to a VPN"

// CheckListenAddress refuses plain HTTP on every interface without the switch.
func CheckListenAddress(l Listener) error {
	if !l.TLS() && listenaddr.EveryInterface(l.Address) && os.Getenv(AnyInterfaceEnv) != "1" {
		return fmt.Errorf("dashboard listener %s: dashboard.listen names every interface without dashboard.tls; use 127.0.0.1, set dashboard.tls, or set %s=1 only when the port is not reachable from outside (e.g. published on 127.0.0.1 of the host)", l.Address, AnyInterfaceEnv)
	}
	return nil
}

// CheckListener checks, without binding, what the dashboard would refuse when it
// opens its listener.
func CheckListener(l Listener) error {
	report := preflight.New("schild")
	report.ServingCert(CertFileKey, l.CertFile)
	if err := report.Err(); err != nil {
		return err
	}
	if !l.Enabled {
		return nil
	}
	if _, _, err := net.SplitHostPort(l.Address); err != nil {
		return fmt.Errorf("dashboard listener %q: %w", l.Address, err)
	}
	if !l.TLS() {
		return CheckListenAddress(l)
	}
	if _, err := tls.LoadX509KeyPair(l.CertFile, l.KeyFile); err != nil {
		return fmt.Errorf("dashboard listener %s: %w", l.Address, err)
	}
	return nil
}

// WarnExposed warns when the dashboard listens beyond loopback. No contract
// forbids that (a VPN address is a fair choice), so the gateway starts and says so.
func WarnExposed(log *slog.Logger, l Listener) {
	if l.Enabled && !listenaddr.Loopback(l.Address) {
		msg := ExposedMsg
		if l.TLS() {
			msg = ExposedTLSMsg
		}
		log.Warn(msg, "listen", l.Address)
	}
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
