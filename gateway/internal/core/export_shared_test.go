//go:build !release

package core

import (
	"context"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	allowlist "github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// The keys of the store behind shared things, and the calls of the dashboard
// and the integration API that write them, for the group tests of
// cluster_shared_*_test.go.
const (
	OverlayKey          = overlayKey
	RulesKey            = waf.RuntimeConfigKey
	RuleStateByKey      = waf.RuleOwnersKey
	RuleExceptionsKey   = ruleExceptionsKey
	WebsiteAllowlistKey = allowlist.WebsiteAllowlistKey
	WebsiteBlocksKey    = "website_blocks_v1" // of schild.behaviour
)

// TakeRulesOfGroup is what the group does with changed settings of the rules, in a build
// without the module schild.waf.
func (gw *Gateway) TakeRulesOfGroup(ctx context.Context, value string) error {
	old, _ := gw.Store.Get(ctx, RulesKey) // nil without one
	return gw.rulesWithoutModule()[0].Take(ctx, old, []byte(value))
}

// RuleExceptions is listRuleExceptions of the dashboard.
func (gw *Gateway) RuleExceptions() []contractapi.RuleException {
	gw.exceptionsMu.Lock()
	defer gw.exceptionsMu.Unlock()
	return append([]contractapi.RuleException(nil), gw.exceptions...)
}

// CreateRuleException is createRuleException of the dashboard.
func (gw *Gateway) CreateRuleException(ctx context.Context, req contractapi.ExceptionRequest) (contractapi.RuleException, error) {
	return gw.createRuleException(ctx, req, "", "")
}

// RemoveRuleException is removeRuleException of the dashboard; with rules
// it takes only those out (removeRuleExceptionRule).
func (gw *Gateway) RemoveRuleException(ctx context.Context, key string, rules []string) (bool, error) {
	return gw.removeRuleException(ctx, key, rules, "test", "", "")
}

// WebsiteBlocks is the list of the blocks set by hand for a website.
func (gw *Gateway) WebsiteBlocks(ctx context.Context, website string) []behaviour.WebsiteBlock {
	return gw.behaviour().BlocksOfWebsite(ctx, website)
}

// AddWebsiteBlock is createBlock of the integration API.
func (gw *Gateway) AddWebsiteBlock(ctx context.Context, website, ip, reason string, d time.Duration) (behaviour.WebsiteBlock, error) {
	return gw.behaviour().AddWebsiteBlock(ctx, behaviour.WebsiteBlock{Website: website, IP: ip, Reason: reason, TokenID: "pk_test", TokenLabel: "portal"}, d)
}

// RemoveWebsiteBlock is deleteBlock of the integration API.
func (gw *Gateway) RemoveWebsiteBlock(ctx context.Context, website, id string) (found bool, err error) {
	found, _, err = gw.behaviour().RemoveWebsiteBlock(ctx, website, id)
	return found, err
}
