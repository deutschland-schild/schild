package rule_exceptions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
)

// NameExceptionGrant names a rule exception by its key and its rule
// (contractapi.GrantEntryKey), so the rules of one exception are entries of their
// own: two gateways that set different rules for one value both keep theirs, and a
// removal removes the rules it names and no other. Only a grant is taken from
// another gateway.
func NameExceptionGrant(item []byte) (name string, valid bool, err error) {
	var g struct {
		Key  *string `json:"exception"`
		Rule *string `json:"rule"`
	}
	if json.Unmarshal(item, &g) != nil || g.Key == nil || g.Rule == nil {
		return "", false, errors.New("item of the rule exceptions has no exception and rule")
	}
	var whole contractapi.ExceptionGrant
	valid = json.Unmarshal(item, &whole) == nil && contractapi.ValidGrant(whole)
	return contractapi.GrantEntryKey(*g.Key, *g.Rule), valid, nil
}

// TakeExceptionsOfGroup builds the rules with the grants of the group, then stores them
// (cluster.SharedValue). A build that fails leaves the running rules and the stored
// grants.
//
// Nothing is settled here. A grant is one rule of one exception and an
// entry of its own (NameExceptionGrant), so what two gateways set for one value
// at the same moment are different entries unless they name the same rule,
// and then both say the same: that rule is off for that value. The record
// with the later clock names who took it off and why.
func (e *RuleExceptions) TakeExceptionsOfGroup(ctx context.Context, old, v []byte) error {
	next, dropped, err := readExceptionGrants(v)
	if err != nil {
		return err
	}
	if dropped > 0 {
		// NameExceptionGrant lets none in, so this is a value written past it.
		return fmt.Errorf("%d entries of the group are no grant of a rule exception", dropped)
	}
	e.lock.Lock()
	defer e.lock.Unlock()
	view, nums, err := e.numbers.numbered(next)
	if err != nil {
		return err
	}
	text, err := renderRuleExceptions(view)
	if err != nil {
		return err
	}
	if err := e.options.Rules.SetExceptions(text); err != nil {
		return fmt.Errorf("the rules did not build with the exceptions of the group: %w", err)
	}
	wrote := !nums.same(e.numbers)
	if wrote {
		err = e.putNumbers(ctx, nums)
	}
	if err == nil {
		err = e.options.Database.Swap(ctx, RuleExceptionsKey, old, v)
	}
	if err != nil {
		e.keepNumbers(ctx, wrote)
		if old, rerr := renderRuleExceptions(e.exceptions); rerr == nil {
			_ = e.options.Rules.SetExceptions(old)
		}
		return err
	}
	e.grants, e.exceptions, e.numbers = next, view, nums
	return nil
}
