//go:build !release

// Package waftest is what the tests of others need of the module waf (CODING_GUIDELINES.md,
// section 8). TEST ONLY.
package waftest

import (
	"log/slog"

	"github.com/deutschland-schild/schild/gateway/feature/waf/internal"
)

// WAFService is the service of the module.
type WAFService = internal.WAFService

// HubOfGroup is what a group needs of the source of the hub rules.
type HubOfGroup = internal.HubOfGroup

// NewHubExchange hands the hub rules to the group.
func NewHubExchange(log *slog.Logger) *internal.HubExchange {
	return internal.NewHubExchange(log)
}
