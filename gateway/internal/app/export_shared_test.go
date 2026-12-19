//go:build !release

package app

import (
	"context"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
)

// The keys of the store behind shared things, and the calls of the dashboard
// and the integration API that write them, for the group tests of
// cluster_shared_*_test.go.
const (
	OverlayKey          = overlayKey
	DashLimitsKey       = dashLimitsKey
	RuleStateByKey      = ownersKey
	RuleExceptionsKey   = ruleExceptionsKey
	WebsiteAllowlistKey = websiteAllowlistKey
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

// WebsiteAllowlist is the list of own addresses of a website.
func (a *App) WebsiteAllowlist(ctx context.Context, website string) []WebsiteAllowEntry {
	return a.portalAllowlistList(ctx, website)
}

// AddWebsiteAllow is createAllowlistEntry of the integration API.
func (a *App) AddWebsiteAllow(ctx context.Context, website, ip, label string) (WebsiteAllowEntry, error) {
	return a.portalAllowlistAdd(ctx, website, ip, "", "", label, "never", "pk_test", "portal", "")
}

// RemoveWebsiteAllow is deleteAllowlistEntry of the integration API.
func (a *App) RemoveWebsiteAllow(ctx context.Context, website, id string) (found bool, err error) {
	found, _, err = a.portalAllowlistRemove(ctx, website, id)
	return found, err
}

// WebsiteBlocks is the list of the blocks set by hand for a website.
func (a *App) WebsiteBlocks(ctx context.Context, website string) []behaviour.WebsiteBlock {
	return a.portalBlocksList(ctx, website)
}

// AddWebsiteBlock is createBlock of the integration API.
func (a *App) AddWebsiteBlock(ctx context.Context, website, ip, reason string, d time.Duration) (behaviour.WebsiteBlock, error) {
	return a.portalBlockCreate(ctx, website, ip, "", reason, d, "pk_test", "portal", "")
}

// RemoveWebsiteBlock is deleteBlock of the integration API.
func (a *App) RemoveWebsiteBlock(ctx context.Context, website, id string) (found bool, err error) {
	found, _, err = a.portalBlockRemove(ctx, website, id)
	return found, err
}
