package app

import (
	"log/slog"
	"net"
	"net/netip"

	"github.com/deutschland-schild/schild/contract/config"
)

// Loopback reports whether a listen address only serves this host. An empty
// host, a name other than localhost and an unreadable address do not count.
func Loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// DashboardExposedMsg says what a plain-HTTP dashboard outside loopback means.
// Actions there ask for no further password (FEAT-01), so the session and the way
// to the port are all that stands in front of them.
const DashboardExposedMsg = "the dashboard is not on loopback: everybody who reaches this port can try to log in, and a logged-in session can use every action without a further password. Set listen.dashboard to 127.0.0.1 and reach it with ssh -L, or restrict the port to a VPN"

// DashboardExposedTLSMsg is the startup warning when a non-loopback dashboard
// serves TLS (ADR-0007): transport is encrypted, but anyone reaching the port can
// still attempt a login, so the port should stay restricted to a VPN.
const DashboardExposedTLSMsg = "the dashboard is not on loopback (TLS active): everybody who reaches this port can try to log in, and a logged-in session can use every action without a further password. Restrict the port to a VPN"

// WarnDashboardExposed warns at start when the dashboard listens beyond
// loopback. No contract forbids that (a VPN address is a fair choice), so the
// gateway starts and says so.
func WarnDashboardExposed(log *slog.Logger, cfg *config.Site) {
	if *cfg.Dashboard.Enabled && !Loopback(cfg.Listen.Dashboard) {
		msg := DashboardExposedMsg
		if cfg.Dashboard.TLS.On() {
			msg = DashboardExposedTLSMsg
		}
		log.Warn(msg, "listen", cfg.Listen.Dashboard)
	}
}

// MetricsExposedMsg warns when listen.metrics binds a non-loopback address (ADR-0007).
const MetricsExposedMsg = "metrics listener is not on loopback: /metrics is unauthenticated and exposes operational metadata. Bind listen.metrics to 127.0.0.1 or restrict the port to an internal/VPN network"

// WarnMetricsExposed warns at start when listen.metrics listens beyond loopback.
func WarnMetricsExposed(log *slog.Logger, cfg *config.Site) {
	if cfg.Listen.Metrics != "" && !Loopback(cfg.Listen.Metrics) {
		log.Warn(MetricsExposedMsg, "listen", cfg.Listen.Metrics)
	}
}

// DashboardURL is the address to open for a dashboard listen address as seen
// from the host itself: a wildcard or empty host becomes loopback.
func DashboardURL(addr string, tlsOn bool) string {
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
