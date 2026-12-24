//go:build !release

package core

import (
	"context"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	allowlist "github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/impl"
	blocked_addresses_contract "github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses"
	blocked_addresses "github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// The keys of the store behind shared things, and the calls of the dashboard
// and the integration API that write them, for the group tests of
// cluster_shared_*_test.go.
const (
	OverlayKey          = "settings_overlay_v1"
	RulesKey            = waf.RuntimeConfigKey
	RuleStateByKey      = waf.RuleOwnersKey
	RuleExceptionsKey   = waf.RuleExceptionsKey
	WebsiteAllowlistKey = allowlist.WebsiteAllowlistKey
	WebsiteBlocksKey    = blocked_addresses.StoreKey
)

// TakeRulesOfGroup is what the group does with changed settings of the rules, in a build
// without the module schild.waf.
func (gw *Gateway) TakeRulesOfGroup(ctx context.Context, value string) error {
	old, _ := gw.database().Get(ctx, RulesKey) // nil without one
	stored, err := modules.FindRequired[cluster.SharesForAbsentModules](gw.RunningModules())
	if err != nil {
		return err
	}
	return stored.ValuesOfAbsentModules()[0].Take(ctx, old, []byte(value))
}

// ruleExceptions are those of the module schild.waf; without it there are none.
func (gw *Gateway) ruleExceptions() ruleset.RuleExceptions {
	x, _ := modules.FindOrAbsent(gw.RunningModules(), ruleset.NoRuleExceptions)
	return x
}

// RuleExceptions is listRuleExceptions of the dashboard.
func (gw *Gateway) RuleExceptions() []contractapi.RuleException {
	return gw.ruleExceptions().AllExceptions()
}

// CreateRuleException is createRuleException of the dashboard.
func (gw *Gateway) CreateRuleException(ctx context.Context, req contractapi.ExceptionRequest) (contractapi.RuleException, error) {
	return gw.ruleExceptions().SetException(ctx, req, ruleset.Actor{Kind: contractapi.SetByDashboard})
}

// RemoveRuleException is removeRuleException of the dashboard; with rules
// it takes only those out (removeRuleExceptionRule).
func (gw *Gateway) RemoveRuleException(ctx context.Context, key string, rules []string) (bool, error) {
	return gw.ruleExceptions().RemoveException(ctx, key, rules, "test", ruleset.Actor{Kind: contractapi.SetByDashboard})
}

// WebsiteBlocks is the list of the blocks set by hand for a website.
func (gw *Gateway) WebsiteBlocks(ctx context.Context, website string) []blocked_addresses_contract.BlockedAddress {
	return gw.blockedAddresses().BlockedFor(ctx, website)
}

// AddWebsiteBlock is createBlock of the integration API.
func (gw *Gateway) AddWebsiteBlock(ctx context.Context, website, ip, reason string, d time.Duration) (blocked_addresses_contract.BlockedAddress, error) {
	return gw.blockedAddresses().Block(ctx, blocked_addresses_contract.BlockedAddress{Website: website, IP: ip, Reason: reason, TokenID: "pk_test", TokenLabel: "portal"}, d)
}

// RemoveWebsiteBlock is deleteBlock of the integration API.
func (gw *Gateway) RemoveWebsiteBlock(ctx context.Context, website, id string) (found bool, err error) {
	found, _, err = gw.blockedAddresses().Unblock(ctx, website, id)
	return found, err
}
