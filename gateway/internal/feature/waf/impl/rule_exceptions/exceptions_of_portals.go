package rule_exceptions

import (
	"cmp"
	"context"
	"slices"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// exceptionFor is an exception as an actor reads it. A portal reads the
// reason, author and time of what was set through its API when the
// exception holds such a rule (portalException); everyone else reads those
// of the oldest rule.
func (e *RuleExceptions) exceptionFor(by ruleset.Actor, x contractapi.RuleException) contractapi.RuleException {
	if by.Kind == author.Integration {
		return e.portalException(x)
	}
	return x
}

// portalException is an exception in the view of the integration API. When
// a rule of it was set through that API, the reason, author, token and time
// are those of the oldest such rule: the exception reads as set by a portal
// and RemoveExceptionOfPortal takes those rules out. Runs under lock.
func (e *RuleExceptions) portalException(x contractapi.RuleException) contractapi.RuleException {
	var own []contractapi.ExceptionGrant
	for _, g := range e.grants {
		if g.Key == x.Key && g.SetBy == author.Integration {
			own = append(own, g)
		}
	}
	if len(own) == 0 {
		return x
	}
	first := slices.MinFunc(own, func(a, b contractapi.ExceptionGrant) int {
		return cmp.Or(cmp.Compare(a.Created, b.Created), cmp.Compare(a.Rule, b.Rule))
	})
	x.Reason, x.SetBy, x.TokenID, x.TokenLabel, x.Created = first.Reason, first.SetBy, first.TokenID, first.TokenLabel, first.Created
	return x
}

// RemoveExceptionOfPortal removes what the integration API (ADR-0009) set of an
// exception of one website: the rules set through it. Rules an agent or
// the operator set for the same value stay, and the exception stands with
// them. found is false for an unknown key and for an exception of another
// website: a portal cannot tell the two apart. own is false for an
// exception that holds no rule set through the API.
func (e *RuleExceptions) RemoveExceptionOfPortal(ctx context.Context, website, key, reason string, by ruleset.Actor) (found, own bool, err error) {
	e.lock.Lock()
	defer e.lock.Unlock()
	x, ok := exceptionOf(e.exceptions, key)
	if !ok || x.Website != website {
		return false, false, nil
	}
	ok, err = e.removeGrantsLocked(ctx, x, func(g contractapi.ExceptionGrant) bool { return g.SetBy == author.Integration },
		reason, by)
	return true, ok, err
}

// ExceptionsOfWebsite are the exceptions of one website, as a portal reads
// them (portalException).
func (e *RuleExceptions) ExceptionsOfWebsite(website string) []contractapi.RuleException {
	e.lock.Lock()
	defer e.lock.Unlock()
	var out []contractapi.RuleException
	for _, x := range e.exceptions {
		if x.Website == website {
			out = append(out, e.portalException(x))
		}
	}
	return out
}
