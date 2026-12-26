package preflight

import (
	"errors"
	"fmt"
	"os"

	preflight_contract "github.com/deutschland-schild/schild/gateway/feature/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/lib/listenaddr"
)

// localChecks are the notes of `schild preflight` beyond the key check:
// data dir, the lines of the modules and listen addresses (ADR-0014). The error is that of
// modules whose settings in the config at configPath keep schild from starting.
func localChecks(modules []preflight_contract.Checks, healthListen, configPath, dataDir string) (out []string, err error) {
	if fi, err := os.Stat(dataDir); err != nil || !fi.IsDir() {
		out = append(out, fmt.Sprintf("note      data dir %s does not exist yet (created at start)", dataDir))
	} else {
		out = append(out, fmt.Sprintf("ok        data dir %s", dataDir))
	}
	for _, m := range modules {
		if m.Host != nil {
			lines, refused := m.Host(configPath, os.Getenv)
			out, err = append(out, lines...), errors.Join(err, refused)
		}
	}
	for _, m := range modules {
		if m.Addresses != nil {
			lines, refused := m.Addresses(configPath)
			out, err = append(out, lines...), errors.Join(err, refused)
		}
	}
	if healthListen != "" {
		out = append(out, listenaddr.PreflightLine("health", healthListen, fmt.Sprintf("ok        health on %s (dedicated readiness listener for load balancers)", healthListen)))
	}
	return out, err
}
