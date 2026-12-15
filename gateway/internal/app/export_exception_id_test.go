//go:build !release

package app

import (
	"context"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
)

// The store rows of the rule exceptions (tests).
const (
	RuleExceptionsV2Key = ruleExceptionsV2Key
	ExceptionNumbersKey = exceptionNumbersKey
	// MarkGenericThings is the note of the keys of the store a gateway
	// shared without registration.
	MarkGenericThings = markGenericThings
)

// SharedGenericIDs are the keys of the store this gateway shares without
// registration.
func (a *App) SharedGenericIDs() []string {
	a.sharedMu.Lock()
	defer a.sharedMu.Unlock()
	var out []string
	for id := range a.sharedGeneric {
		out = append(out, id)
	}
	return out
}

// HoldRuleExceptionSync stops the sync of the shared things of this gateway:
// what is set on it stays on it, and it takes nothing from the group. The
// release hands its rule exceptions to the group first and takes what the
// group holds after that. Two gateways held at once and released one after
// the other have both committed and both published before either hears of
// the other.
func (a *App) HoldRuleExceptionSync() (release func()) {
	a.sharedMu.Lock()
	return func() {
		for _, t := range a.shared {
			if t.id == ruleExceptionsKey {
				a.syncThing(context.Background(), t, true)
			}
		}
		a.sharedMu.Unlock()
	}
}

// CreateRuleExceptionAs is createRuleException of an actor: an agent with
// its token, or a portal (integration) with its key.
func (a *App) CreateRuleExceptionAs(ctx context.Context, req contractapi.ExceptionRequest, actor, tokenID, label string) (contractapi.RuleException, error) {
	return a.createRuleExceptionBy(ctx, req, actor, tokenID, label)
}

// RemovePortalException is removeException of the integration API.
func (a *App) RemovePortalException(ctx context.Context, website, key string) (found, own bool, err error) {
	return a.removePortalException(ctx, website, key, "test", "pk_test", "portal")
}

// PortalExceptions is listExceptions of the integration API.
func (a *App) PortalExceptions(ctx context.Context, website string) []contractapi.RuleException {
	return a.portalExceptions(ctx, website)
}

// ExceptionGrants are the grants this gateway stores.
func (a *App) ExceptionGrants() []contractapi.ExceptionGrant {
	a.exceptionsMu.Lock()
	defer a.exceptionsMu.Unlock()
	return append([]contractapi.ExceptionGrant(nil), a.grants...)
}

// TakeStaleRuleExceptions hands the receiver grants of the group against a
// stored list that is no longer the stored one, as a change that arrives
// late does.
func (a *App) TakeStaleRuleExceptions(old []byte) error {
	return a.takeRuleExceptions(context.Background(), old, []byte("[]"))
}
