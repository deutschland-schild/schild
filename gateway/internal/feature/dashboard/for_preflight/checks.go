package for_preflight

import (
	"fmt"

	contract "github.com/deutschland-schild/schild/contract/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/lib/listenaddr"
)

// Checks are the certificate of the dashboard and who reaches its address.
func Checks(settings dashboard.ReadsListener) preflight.Checks {
	return preflight.Checks{
		Keys: func(configPath string, report *contract.Report) error {
			listener, err := settings.ListenerInFile(configPath)
			if err != nil {
				return err
			}
			report.ServingCert(dashboard.CertFileKey, listener.CertFile)
			return nil
		},
		Addresses: func(configPath string) ([]string, error) {
			listener, err := settings.ListenerInFile(configPath)
			if err != nil {
				return nil, err
			}
			return []string{listenaddr.PreflightLine("dashboard", listener.Address, exposedLine(listener))}, nil
		},
	}
}

// exposedLine is the line for an address beyond loopback, "" while nobody listens there.
func exposedLine(listener dashboard.Listener) string {
	if !listener.Enabled {
		return ""
	}
	msg := dashboard.ExposedMsg
	if listener.TLS() {
		msg = dashboard.ExposedTLSMsg
	}
	return fmt.Sprintf("WARN      dashboard on %s: %s", listener.Address, msg)
}
