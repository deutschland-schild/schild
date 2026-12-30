package ruleset

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/deutschland-schild/schild/contract/integration"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
)

// RuleExceptions are the exceptions from rules (ADR-0006), for the dashboard and the APIs. An
// exception takes one named value of one path of a website off some rules. The kind of an
// Actor is that of an agent, the dashboard or a portal here.
//
// A change that is refused returns an *ErrExceptionRefused.
type RuleExceptions interface {
	AllExceptions() []contractapi.RuleException
	// SetException adds the rules of req to the exception of its value. When that holds them
	// all, nothing changes.
	SetException(ctx context.Context, req contractapi.ExceptionRequest, by Actor) (contractapi.RuleException, error)
	// RemoveException reports false for an unknown key or a rule the exception does not hold.
	// With rules it takes only those out (ADR-0006).
	RemoveException(ctx context.Context, key string, rules []string, reason string, by Actor) (bool, error)

	// ExceptionsOfWebsite are those of one website as a portal reads them: an exception that
	// holds a rule of a portal says who of them set it.
	ExceptionsOfWebsite(website string) []contractapi.RuleException
	// RemoveExceptionOfPortal takes out of an exception of the website the rules that were
	// set through the integration API. NotOwn: it holds no such rule.
	RemoveExceptionOfPortal(ctx context.Context, website, key, reason string, by Actor) (integration.Removal, error)
}

// ErrExceptionRefused is the reason of a refused exception. Code is the
// problem code of the answer.
type ErrExceptionRefused struct {
	Code   string
	Status int
	Detail string
}

func (e *ErrExceptionRefused) Error() string { return e.Code + ": " + e.Detail }

// NoRuleExceptions stands in for a build without the module: no rule runs, so there is nothing
// to except from.
var NoRuleExceptions RuleExceptions = noRuleExceptions{}

type noRuleExceptions struct{}

func (noRuleExceptions) AllExceptions() []contractapi.RuleException {
	return []contractapi.RuleException{}
}

func (noRuleExceptions) SetException(_ context.Context, req contractapi.ExceptionRequest, _ Actor) (contractapi.RuleException, error) {
	return contractapi.RuleException{}, UnknownRule(strings.Join(req.Rules, ", "), req.Repository)
}

func (noRuleExceptions) RemoveException(context.Context, string, []string, string, Actor) (bool, error) {
	return false, nil
}

func (noRuleExceptions) ExceptionsOfWebsite(string) []contractapi.RuleException { return nil }

func (noRuleExceptions) RemoveExceptionOfPortal(context.Context, string, string, string, Actor) (integration.Removal, error) {
	return integration.NotFound, nil
}

// UnknownRule refuses an exception for a rule that does not run.
func UnknownRule(id, repository string) *ErrExceptionRefused {
	return &ErrExceptionRefused{Code: contractapi.CodeUnknownRule, Status: http.StatusBadRequest,
		Detail: fmt.Sprintf("Rule %s of repository %s does not run on this gateway, see listAgentRules.", id, repository)}
}

var _ RuleExceptions = noRuleExceptions{}
