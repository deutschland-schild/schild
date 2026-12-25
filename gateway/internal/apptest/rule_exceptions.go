//go:build !release

package apptest

import (
	"context"
	"encoding/json"
	"github.com/deutschland-schild/schild/contract/integration"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	allowlist "github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/impl"
	blocked_addresses_contract "github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses"
	blocked_addresses "github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	wafimpl "github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// The keys of the store behind shared things, and the calls of the dashboard
// and the integration API that write them, for the group tests of
// feature/cluster/test.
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
func TakeRulesOfGroup(ctx context.Context, gw *core.Gateway, value string) error {
	old, _ := DatabaseOf(gw).Get(ctx, RulesKey) // nil without one
	return ModuleOf[cluster.SharesForAbsentModules](gw).ValuesOfAbsentModules()[0].Take(ctx, old, []byte(value))
}

// RuleExceptionsOf are those of the module schild.waf; without it there are none.
func RuleExceptionsOf(gw *core.Gateway) ruleset.RuleExceptions {
	if x, ok := moduleOf[ruleset.RuleExceptions](gw); ok {
		return x
	}
	return ruleset.NoRuleExceptions
}

// CreateRuleException is createRuleException of the dashboard.
func CreateRuleException(ctx context.Context, gw *core.Gateway, req contractapi.ExceptionRequest) (contractapi.RuleException, error) {
	return RuleExceptionsOf(gw).SetException(ctx, req, ruleset.Actor{Kind: author.Dashboard})
}

// RemoveRuleException is removeRuleException of the dashboard; with rules
// it takes only those out (removeRuleExceptionRule).
func RemoveRuleException(ctx context.Context, gw *core.Gateway, key string, rules []string) (bool, error) {
	return RuleExceptionsOf(gw).RemoveException(ctx, key, rules, "test", ruleset.Actor{Kind: author.Dashboard})
}

// AddWebsiteBlock is createBlock of the integration API.
func AddWebsiteBlock(ctx context.Context, gw *core.Gateway, website, ip, reason string, d time.Duration) (blocked_addresses_contract.BlockedAddress, error) {
	return BlockedAddressesOf(gw).Block(ctx, blocked_addresses_contract.BlockedAddress{Website: website, IP: ip, Reason: reason, TokenID: "pk_test", TokenLabel: "portal"}, d)
}

// RemoveWebsiteBlock is deleteBlock of the integration API.
func RemoveWebsiteBlock(ctx context.Context, gw *core.Gateway, website, id string) (found bool, err error) {
	removal, err := BlockedAddressesOf(gw).Unblock(ctx, website, id)
	return removal != integration.NotFound, err
}

// The store rows of the rule exceptions (tests).
const (
	RuleExceptionsV2Key = waf.RuleExceptionsV2Key
	ExceptionNumbersKey = "rule_exception_numbers_v1"
)

// CreateRuleExceptionAs is createRuleException of an actor: an agent with
// its token, or a portal (integration) with its key.
func CreateRuleExceptionAs(ctx context.Context, gw *core.Gateway, req contractapi.ExceptionRequest, actor author.Kind, tokenID, label string) (contractapi.RuleException, error) {
	return RuleExceptionsOf(gw).SetException(ctx, req, ruleset.Actor{Kind: actor, TokenID: tokenID, Label: label})
}

// RemovePortalException is removeException of the integration API.
func RemovePortalException(ctx context.Context, gw *core.Gateway, website, key string) (integration.Removal, error) {
	return RuleExceptionsOf(gw).RemoveExceptionOfPortal(ctx, website, key, "test", ruleset.Actor{Kind: author.Integration, TokenID: "pk_test", Label: "portal"})
}

// PortalExceptions is listExceptions of the integration API.
func PortalExceptions(_ context.Context, gw *core.Gateway, website string) []contractapi.RuleException {
	return RuleExceptionsOf(gw).ExceptionsOfWebsite(website)
}

// ExceptionGrants are the grants this gateway stores.
func ExceptionGrants(gw *core.Gateway) []contractapi.ExceptionGrant {
	raw, _ := DatabaseOf(gw).Get(context.Background(), waf.RuleExceptionsKey) // nil without one
	var grants []contractapi.ExceptionGrant
	_ = json.Unmarshal(raw, &grants)
	return grants
}

// TakeStaleRuleExceptions hands the receiver grants of the group against a
// stored list that is no longer the stored one, as a change that arrives
// late does.
func TakeStaleRuleExceptions(gw *core.Gateway, old []byte) error {
	return ModuleOf[*wafimpl.WAFService](gw).TakeExceptionsOfGroup(context.Background(), old, []byte("[]"))
}
