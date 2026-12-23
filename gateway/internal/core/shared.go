package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/core/storage/retention"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// coreShares is what the core shares with the group, said as a module says it.
type coreShares struct{ gw *Gateway }

// agentPseudonymKey is the key behind the pseudonyms of clients in the agent API.
const agentPseudonymKey = "agent_pseudonym_key_v1"

// SharedValues are the settings the dashboard changes, who changed them, and the
// rule exceptions.
func (c coreShares) SharedValues() []group.SharedValue {
	return []group.SharedValue{
		{Key: dashLimitsKey, ListID: "id", Take: c.gw.takeStoredSettings(dashLimitsKey)},
		{Key: overlayKey, Depth: 8, Take: c.gw.takeStoredSettings(overlayKey)},
		{Key: retention.StoreKey, Depth: 1, Take: c.gw.takeRetention},
		{Key: ownersKey, Depth: 1},
		{Key: ruleExceptionsKey, NameItem: nameGrant, Take: c.gw.takeRuleExceptions},

		// The agent API reads this key at its first call: a node that served agents
		// before it joined names clients its own way until its next start.
		{Key: agentPseudonymKey, Whole: true},
	}
}

// SharedTables are the tables of schild.db that a group has in common.
func (c coreShares) SharedTables() []group.SharedTable {
	gw := c.gw
	return []group.SharedTable{
		// Of modules, which put them in force (sharedTables). A build without the
		// module shares them all the same: its state would differ from that of its
		// group otherwise.
		{Class: contract.ClassAccess, Name: "allowlist"},
		{Class: contract.ClassAccess, Name: "rule_decisions"},

		// An exception is the same on every node by all it says.
		{Class: contract.ClassAccess, Name: "ip_exceptions", Taken: func(ctx context.Context) {
			if xs, err := gw.Store.ActiveExceptions(ctx, time.Now()); err == nil {
				gw.Gate.Exceptions.Load(xs)
			}
		}},
		{Class: contract.ClassLogins, Name: "users", Taken: func(ctx context.Context) {
			if err := gw.setupCode.ClearWithUsers(ctx); err != nil {
				gw.log.Warn("cluster: setup code not cleared after taking logins", "err", err)
			}
		}},
		{Class: contract.ClassLogins, Name: "sessions"},
		{Class: contract.ClassLogins, Name: "agent_tokens"},
	}
}

// nameGrant names a rule exception by its key and its rule
// (contractapi.GrantEntryKey), so the rules of one exception are entries of their
// own: two gateways that set different rules for one value both keep theirs, and a
// removal removes the rules it names and no other. Only a grant is taken from
// another gateway.
func nameGrant(item []byte) (name string, valid bool, err error) {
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

// ruleRetryAfter is when rules that did not build with what the group sent are built
// again.
var ruleRetryAfter = 15 * time.Second

// reloadSharedRules runs in the sync of the group. Once the store has accepted the
// change, subsequent rounds see identical records. Retry activation separately
// from replication and always rebuild from the latest state.
func (gw *Gateway) reloadSharedRules(ctx context.Context) {
	if gw.rules() == nil {
		return
	}
	crs, err := gw.rules().ReloadShared(ctx)
	gw.Metrics.BaselineProtection.Set(boolf(crs))
	if err != nil {
		gw.ruleRetry = time.Now().Add(ruleRetryAfter)
		ratelog.Error(gw.log, "cluster: rule activation failed, retry scheduled", "err", err)
		return
	}
	gw.ruleRetry = time.Time{}
}

// retrySharedRules builds the rules again that did not build, once it is time.
func (gw *Gateway) retrySharedRules(ctx context.Context) {
	if !gw.ruleRetry.IsZero() && !time.Now().Before(gw.ruleRetry) {
		gw.reloadSharedRules(ctx)
	}
}

// takeStoredSettings stores the settings overlay or the dashboard's rate
// limits of another node and applies both, validated with this node's
// schild.yaml as at the start. A value that does not fit this node's file
// is not stored: the node keeps its settings and says so.
func (gw *Gateway) takeStoredSettings(id string) func(ctx context.Context, old, v []byte) error {
	return func(ctx context.Context, old, v []byte) error {
		gw.mu.Lock()
		ov, dash := gw.overlay, gw.dashLimits
		switch id {
		case overlayKey:
			ov = map[string]any{}
			if len(v) > 0 {
				if err := json.Unmarshal(v, &ov); err != nil {
					gw.mu.Unlock()
					return err
				}
			}
		case dashLimitsKey:
			dash = nil
			if len(v) > 0 {
				if err := json.Unmarshal(v, &dash); err != nil {
					gw.mu.Unlock()
					return err
				}
			}
		}
		next, err := gw.mergedWith(ov, dash)
		if err != nil {
			gw.mu.Unlock()
			return fmt.Errorf("settings of the group do not fit the schild.yaml of this node (config drift): %w", err)
		}
		if err := gw.Store.Swap(ctx, id, old, v); err != nil {
			gw.mu.Unlock()
			return err
		}
		prev := gw.Config()
		gw.overlay, gw.dashLimits = ov, dash
		gw.cfg.Store(next)
		gw.applyRuntime(ctx, prev, next)
		gw.mu.Unlock()
		// States and CRS settings of the rule repositories need the rules
		// built again; the registry takes its own lock, so after ours.
		if !reflect.DeepEqual(prev.Rules, next.Rules) {
			gw.reloadSharedRules(ctx)
		}
		return nil
	}
}

// takeRuleExceptions builds the rules with the grants of the group, then
// stores them. A build that fails leaves the running rules and the stored
// grants.
//
// Nothing is settled here. A grant is one rule of one exception and an
// entry of its own (nameGrant), so what two gateways set for one value
// at the same moment are different entries unless they name the same rule,
// and then both say the same: that rule is off for that value. The record
// with the later clock names who took it off and why.
func (gw *Gateway) takeRuleExceptions(ctx context.Context, old, v []byte) error {
	next, dropped, err := readExceptionGrants(v)
	if err != nil {
		return err
	}
	if dropped > 0 {
		// nameGrant lets none in, so this is a value written past it.
		return fmt.Errorf("%d entries of the group are no grant of a rule exception", dropped)
	}
	gw.exceptionsMu.Lock()
	defer gw.exceptionsMu.Unlock()
	view, nums, err := gw.exceptionNums.numbered(next)
	if err != nil {
		return err
	}
	text, err := renderRuleExceptions(view)
	if err != nil {
		return err
	}
	if err := gw.buildExceptions(text); err != nil {
		return fmt.Errorf("the rules did not build with the exceptions of the group: %w", err)
	}
	wrote := !nums.same(gw.exceptionNums)
	if wrote {
		err = gw.putExceptionNumbers(ctx, nums)
	}
	if err == nil {
		err = gw.Store.Swap(ctx, ruleExceptionsKey, old, v)
	}
	if err != nil {
		gw.keepExceptionNumbers(ctx, wrote)
		if old, rerr := renderRuleExceptions(gw.exceptions); rerr == nil {
			_ = gw.buildExceptions(old)
		}
		return err
	}
	gw.grants, gw.exceptions, gw.exceptionNums = next, view, nums
	return nil
}

var _ group.SharesOfGateway = coreShares{}
