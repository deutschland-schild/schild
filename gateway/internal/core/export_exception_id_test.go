//go:build !release

package core

import (
	"context"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
)

// The store rows of the rule exceptions (tests).
const (
	RuleExceptionsV2Key = ruleExceptionsV2Key
	ExceptionNumbersKey = exceptionNumbersKey
)

// CreateRuleExceptionAs is createRuleException of an actor: an agent with
// its token, or a portal (integration) with its key.
func (gw *Gateway) CreateRuleExceptionAs(ctx context.Context, req contractapi.ExceptionRequest, actor, tokenID, label string) (contractapi.RuleException, error) {
	return gw.createRuleExceptionBy(ctx, req, actor, tokenID, label)
}

// RemovePortalException is removeException of the integration API.
func (gw *Gateway) RemovePortalException(ctx context.Context, website, key string) (found, own bool, err error) {
	return gw.removePortalException(ctx, website, key, "test", "pk_test", "portal")
}

// PortalExceptions is listExceptions of the integration API.
func (gw *Gateway) PortalExceptions(ctx context.Context, website string) []contractapi.RuleException {
	return gw.portalExceptions(ctx, website)
}

// ExceptionGrants are the grants this gateway stores.
func (gw *Gateway) ExceptionGrants() []contractapi.ExceptionGrant {
	gw.exceptionsMu.Lock()
	defer gw.exceptionsMu.Unlock()
	return append([]contractapi.ExceptionGrant(nil), gw.grants...)
}

// TakeStaleRuleExceptions hands the receiver grants of the group against a
// stored list that is no longer the stored one, as a change that arrives
// late does.
func (gw *Gateway) TakeStaleRuleExceptions(old []byte) error {
	return gw.takeRuleExceptions(context.Background(), old, []byte("[]"))
}
