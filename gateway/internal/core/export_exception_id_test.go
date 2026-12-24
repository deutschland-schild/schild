//go:build !release

package core

import (
	"context"
	"encoding/json"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	wafimpl "github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// The store rows of the rule exceptions (tests).
const (
	RuleExceptionsV2Key = waf.RuleExceptionsV2Key
	ExceptionNumbersKey = "rule_exception_numbers_v1"
)

// CreateRuleExceptionAs is createRuleException of an actor: an agent with
// its token, or a portal (integration) with its key.
func (gw *Gateway) CreateRuleExceptionAs(ctx context.Context, req contractapi.ExceptionRequest, actor, tokenID, label string) (contractapi.RuleException, error) {
	return gw.ruleExceptions().SetException(ctx, req, ruleset.Actor{Kind: actor, TokenID: tokenID, Label: label})
}

// RemovePortalException is removeException of the integration API.
func (gw *Gateway) RemovePortalException(ctx context.Context, website, key string) (found, own bool, err error) {
	return gw.ruleExceptions().RemoveExceptionOfPortal(ctx, website, key, "test", ruleset.Actor{Kind: contractapi.SetByIntegration, TokenID: "pk_test", Label: "portal"})
}

// PortalExceptions is listExceptions of the integration API.
func (gw *Gateway) PortalExceptions(_ context.Context, website string) []contractapi.RuleException {
	return gw.ruleExceptions().ExceptionsOfWebsite(website)
}

// ExceptionGrants are the grants this gateway stores.
func (gw *Gateway) ExceptionGrants() []contractapi.ExceptionGrant {
	raw, _ := gw.database().Get(context.Background(), waf.RuleExceptionsKey) // nil without one
	var grants []contractapi.ExceptionGrant
	_ = json.Unmarshal(raw, &grants)
	return grants
}

// TakeStaleRuleExceptions hands the receiver grants of the group against a
// stored list that is no longer the stored one, as a change that arrives
// late does.
func (gw *Gateway) TakeStaleRuleExceptions(old []byte) error {
	m, err := modules.FindRequired[*wafimpl.WAFService](gw.RunningModules())
	if err != nil {
		return err
	}
	return m.TakeExceptionsOfGroup(context.Background(), old, []byte("[]"))
}
