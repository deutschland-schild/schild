package dashboard

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/lib/listenaddr"
)

// What the core and the commands know of listen.dashboard without the dashboard.

// AnyInterfaceEnv allows plain HTTP on every interface (ADR-0007).
const AnyInterfaceEnv = "SCHILD_DASHBOARD_ANY_INTERFACE"

// ExposedMsg says what a plain-HTTP dashboard outside loopback means.
// Actions there ask for no further password (FEAT-01), so the session and the way
// to the port are all that stands in front of them.
const ExposedMsg = "the dashboard is not on loopback: everybody who reaches this port can try to log in, and a logged-in session can use every action without a further password. Set listen.dashboard to 127.0.0.1 and reach it with ssh -L, or restrict the port to a VPN"

// ExposedTLSMsg is the startup warning when a non-loopback dashboard
// serves TLS (ADR-0007): transport is encrypted, but anyone reaching the port can
// still attempt a login, so the port should stay restricted to a VPN.
const ExposedTLSMsg = "the dashboard is not on loopback (TLS active): everybody who reaches this port can try to log in, and a logged-in session can use every action without a further password. Restrict the port to a VPN"

// CheckListenAddress refuses plain HTTP on every interface without the switch.
func CheckListenAddress(addr string, tlsCfg config.DashboardTLS) error {
	if !tlsCfg.On() && listenaddr.EveryInterface(addr) && os.Getenv(AnyInterfaceEnv) != "1" {
		return fmt.Errorf("dashboard listener %s: listen.dashboard names every interface without dashboard.tls; use 127.0.0.1, set dashboard.tls, or set %s=1 only when the port is not reachable from outside (e.g. published on 127.0.0.1 of the host)", addr, AnyInterfaceEnv)
	}
	return nil
}

// CheckListener checks, without binding, what the dashboard would refuse when it
// opens its listener.
func CheckListener(cfg *config.Site) error {
	if !*cfg.Dashboard.Enabled {
		return nil
	}
	addr := cfg.Listen.Dashboard
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return fmt.Errorf("dashboard listener %q: %w", addr, err)
	}
	if !cfg.Dashboard.TLS.On() {
		return CheckListenAddress(addr, cfg.Dashboard.TLS)
	}
	if _, err := tls.LoadX509KeyPair(cfg.Dashboard.TLS.CertFile, cfg.Dashboard.TLS.KeyFile); err != nil {
		return fmt.Errorf("dashboard listener %s: %w", addr, err)
	}
	return nil
}

// WarnExposed warns when the dashboard listens beyond loopback. No contract
// forbids that (a VPN address is a fair choice), so the gateway starts and says so.
func WarnExposed(log *slog.Logger, cfg *config.Site) {
	if *cfg.Dashboard.Enabled && !listenaddr.Loopback(cfg.Listen.Dashboard) {
		msg := ExposedMsg
		if cfg.Dashboard.TLS.On() {
			msg = ExposedTLSMsg
		}
		log.Warn(msg, "listen", cfg.Listen.Dashboard)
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
