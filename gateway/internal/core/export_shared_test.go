//go:build !release

package core

import (
	"context"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	allowlist "github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/impl"
)

// The keys of the store behind shared things, and the calls of the dashboard
// and the integration API that write them, for the group tests of
// cluster_shared_*_test.go.
const (
	OverlayKey          = overlayKey
	DashLimitsKey       = dashLimitsKey
	RuleStateByKey      = ownersKey
	RuleExceptionsKey   = ruleExceptionsKey
	WebsiteAllowlistKey = allowlist.WebsiteAllowlistKey
	WebsiteBlocksKey    = websiteBlocksKey
)

// RuleExceptions is listRuleExceptions of the dashboard.
func (a *App) RuleExceptions() []contractapi.RuleException {
	a.exceptionsMu.Lock()
	defer a.exceptionsMu.Unlock()
	return append([]contractapi.RuleException(nil), a.exceptions...)
}

// CreateRuleException is createRuleException of the dashboard.
func (a *App) CreateRuleException(ctx context.Context, req contractapi.ExceptionRequest) (contractapi.RuleException, error) {
	return a.createRuleException(ctx, req, "", "")
}

// RemoveRuleException is removeRuleException of the dashboard; with rules
// it takes only those out (removeRuleExceptionRule).
func (a *App) RemoveRuleException(ctx context.Context, key string, rules []string) (bool, error) {
	return a.removeRuleException(ctx, key, rules, "test", "", "")
}

// WebsiteBlocks is the list of the blocks set by hand for a website.
func (a *App) WebsiteBlocks(ctx context.Context, website string) []modules.WebsiteBlock {
	return a.behaviour().BlocksOfWebsite(ctx, website)
}

// AddWebsiteBlock is createBlock of the integration API.
func (a *App) AddWebsiteBlock(ctx context.Context, website, ip, reason string, d time.Duration) (modules.WebsiteBlock, error) {
	return a.behaviour().AddWebsiteBlock(ctx, modules.WebsiteBlock{Website: website, IP: ip, Reason: reason, TokenID: "pk_test", TokenLabel: "portal"}, d)
}

// RemoveWebsiteBlock is deleteBlock of the integration API.
func (a *App) RemoveWebsiteBlock(ctx context.Context, website, id string) (found bool, err error) {
	found, _, err = a.behaviour().RemoveWebsiteBlock(ctx, website, id)
	return found, err
}
