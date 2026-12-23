package modules

import (
	"github.com/deutschland-schild/schild/contract/config"
)

// HasPreflightLines is a SchildServiceFactory (not a SchildService) with lines of its own
// in `schild preflight`. The command asks a fresh value of each module of the build, before
// Build and without a gateway.
type HasPreflightLines interface {
	// PreflightLines says what the module finds on this host for cfg. A line starts with
	// "ok        ", "note      " or "WARN      ", and names no secret.
	PreflightLines(cfg *config.Site, getenv func(string) string) []string
}
