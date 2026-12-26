package internal

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"os"

	"github.com/deutschland-schild/schild/contract/preflight"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/lib/listenaddr"
)

// certFileKey is the setting a refusal of the certificate names.
const certFileKey = "dashboard.tls.cert_file"

// anyInterfaceEnv allows plain HTTP on every interface (ADR-0007).
const anyInterfaceEnv = "SCHILD_DASHBOARD_ANY_INTERFACE"

// exposedMsg says what a plain-HTTP dashboard outside loopback means.
// Actions there ask for no further password (FEAT-01), so the session and the way
// to the port are all that stands in front of them.
const exposedMsg = "the dashboard is not on loopback: everybody who reaches this port can try to log in, and a logged-in session can use every action without a further password. Set dashboard.listen to 127.0.0.1 and reach it with ssh -L, or restrict the port to a VPN"

// exposedTLSMsg is the startup warning when a non-loopback dashboard
// serves TLS (ADR-0007): transport is encrypted, but anyone reaching the port can
// still attempt a login, so the port should stay restricted to a VPN.
const exposedTLSMsg = "the dashboard is not on loopback (TLS active): everybody who reaches this port can try to log in, and a logged-in session can use every action without a further password. Restrict the port to a VPN"

// checkAddress refuses plain HTTP on every interface without the switch.
func checkAddress(l dashboard.Listener) error {
	if !l.TLS() && listenaddr.EveryInterface(l.Address) && os.Getenv(anyInterfaceEnv) != "1" {
		return fmt.Errorf("dashboard listener %s: dashboard.listen names every interface without dashboard.tls; use 127.0.0.1, set dashboard.tls, or set %s=1 only when the port is not reachable from outside (e.g. published on 127.0.0.1 of the host)", l.Address, anyInterfaceEnv)
	}
	return nil
}

// CheckListener checks, without binding, what the dashboard would refuse when it
// opens its listener.
func CheckListener(l dashboard.Listener) error {
	report := preflight.New("schild")
	report.ServingCert(certFileKey, l.CertFile)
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
		return checkAddress(l)
	}
	if _, err := tls.LoadX509KeyPair(l.CertFile, l.KeyFile); err != nil {
		return fmt.Errorf("dashboard listener %s: %w", l.Address, err)
	}
	return nil
}

// warnExposed warns when the dashboard listens beyond loopback. No contract
// forbids that (a VPN address is a fair choice), so the gateway starts and says so.
func warnExposed(l dashboard.Listener, log *slog.Logger) {
	if l.Enabled && !listenaddr.Loopback(l.Address) {
		msg := exposedMsg
		if l.TLS() {
			msg = exposedTLSMsg
		}
		log.Warn(msg, "listen", l.Address)
	}
}
