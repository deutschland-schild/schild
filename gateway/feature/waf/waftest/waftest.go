//go:build !release

// Package waftest is what the tests of others need of the module waf (CODING_GUIDELINES.md,
// section 8). TEST ONLY.
package waftest

import (
	"log/slog"

	"github.com/deutschland-schild/schild/gateway/feature/waf/internal"
	"github.com/deutschland-schild/schild/gateway/feature/waf/internal/registry"
	"github.com/deutschland-schild/schild/gateway/feature/waf/internal/rule_exceptions"
)

// WAFService is the service of the module.
type WAFService = internal.WAFService

// HubOfGroup is what a group needs of the source of the hub rules.
type HubOfGroup = internal.HubOfGroup

// NewHubExchange hands the hub rules to the group.
func NewHubExchange(log *slog.Logger) *internal.HubExchange {
	return internal.NewHubExchange(log)
}

// The rows of schild.db of the module.
const (
	// RuleOwnersStoreKey has who set the state of each rule repository.
	RuleOwnersStoreKey = registry.RuleOwnersKey
	// RuleExceptionsStoreKey has the grants of the rule exceptions.
	RuleExceptionsStoreKey = rule_exceptions.RuleExceptionsKey
	// RuleExceptionsV2StoreKey has the rule exceptions of 0.1.0-alpha.15 and before.
	RuleExceptionsV2StoreKey = rule_exceptions.RuleExceptionsV2Key
)
