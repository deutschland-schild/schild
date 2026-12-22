package app

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// coreShares is what the core shares with the group, said as a module says it.
type coreShares struct{ a *App }

// agentPseudonymKey is the key behind the pseudonyms of clients in the agent API.
const agentPseudonymKey = "agent_pseudonym_key_v1"

// SharedValues are the settings the dashboard changes, who changed them, and the
// rule exceptions.
func (c coreShares) SharedValues() []modules.SharedValue {
	return []modules.SharedValue{
		{Key: dashLimitsKey, ListID: "id", Take: c.a.takeStoredSettings(dashLimitsKey)},
		{Key: overlayKey, Depth: 8, Take: c.a.takeStoredSettings(overlayKey)},
		{Key: ownersKey, Depth: 1},
		{Key: ruleExceptionsKey, NameItem: nameGrant, Take: c.a.takeRuleExceptions},

		// The agent API reads this key at its first call: a node that served agents
		// before it joined names clients its own way until its next start.
		{Key: agentPseudonymKey, Whole: true},
	}
}

// SharedTables are the tables of schild.db that a group has in common.
func (c coreShares) SharedTables() []modules.SharedTable {
	a := c.a
	return []modules.SharedTable{
		// Of modules, which put them in force (sharedTables). A build without the
		// module shares them all the same: its state would differ from that of its
		// group otherwise.
		{Class: contract.ClassAccess, Name: "allowlist"},
		{Class: contract.ClassAccess, Name: "rule_decisions"},

		// An exception is the same on every node by all it says.
		{Class: contract.ClassAccess, Name: "ip_exceptions", Taken: func(ctx context.Context) {
			if xs, err := a.Store.ActiveExceptions(ctx, time.Now()); err == nil {
				a.Gate.Exceptions.Load(xs)
			}
		}},
		{Class: contract.ClassLogins, Name: "users", Taken: func(ctx context.Context) {
			if err := a.setupCode.ClearWithUsers(ctx); err != nil {
				a.log.Warn("cluster: setup code not cleared after taking logins", "err", err)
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

// sharedValues are what the core and the modules that run now share, the modules by
// their id.
func (a *App) sharedValues() []modules.SharedValue {
	out := coreShares{a}.SharedValues()
	for _, m := range modules.All[modules.HasSharedValues](a.core()) {
		out = append(out, m.SharedValues()...)
	}
	return out
}

// sharedTables: that of a module takes the place of the one the core lists.
func (a *App) sharedTables() []modules.SharedTable {
	out := coreShares{a}.SharedTables()
	for _, m := range modules.All[modules.HasSharedTables](a.core()) {
		for _, t := range m.SharedTables() {
			out = append(slices.DeleteFunc(out, func(of modules.SharedTable) bool { return of.Name == t.Name }), t)
		}
	}
	return out
}

func (a *App) sharedValue(key string) (v modules.SharedValue, ok bool) {
	for _, v := range a.sharedValues() {
		if v.Key == key {
			return v, true
		}
	}
	return v, false
}

var (
	_ modules.HasSharedValues = coreShares{}
	_ modules.HasSharedTables = coreShares{}
)
