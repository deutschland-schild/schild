//go:build !release

// Package dynamic_routestest is what the tests of others need of the websites added while the
// gateway runs (CODING_GUIDELINES.md, section 8). TEST ONLY.
package dynamic_routestest

import (
	"github.com/deutschland-schild/schild/gateway/feature/dynamic_routes/internal"
)

// DynamicRoutesService is the service of the module.
type DynamicRoutesService = internal.DynamicRoutesService
