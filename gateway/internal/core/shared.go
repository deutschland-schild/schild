package core

import (
	"context"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// agentPseudonymKey is the key behind the pseudonyms of clients in the agent API.
const agentPseudonymKey = "agent_pseudonym_key_v1"

// retiredSettings are things of class settings this build does not share.
var retiredSettings = map[string]bool{waf.RuleExceptionsV2Key: true, overlayKey: true}

// sharedValues are the settings the dashboard changes, and what modules share that this
// build does not have.
func (gw *Gateway) sharedValues() []modules.ValueForGroup {
	return append(gw.rulesWithoutModule(), []modules.ValueForGroup{
		{Key: retention.StoreKey, Depth: 1, Take: gw.takeRetention},

		// The agent API reads this key at its first call: a node that served agents
		// before it joined names clients its own way until its next start.
		{Key: agentPseudonymKey, Whole: true},
	}...)
}

// sharedTables are the tables of schild.db that a group has in common.
func (gw *Gateway) sharedTables() []modules.TableForGroup {
	return []modules.TableForGroup{
		// Of modules, which put them in force (sharedTables). A build without the
		// module shares them all the same: its state would differ from that of its
		// group otherwise.
		{Class: contract.ClassAccess, Name: "allowlist"},
		{Class: contract.ClassAccess, Name: "rule_decisions"},
		{Class: contract.ClassLogins, Name: "users"},
		{Class: contract.ClassLogins, Name: "sessions"},

		// An exception is the same on every node by all it says.
		{Class: contract.ClassAccess, Name: "ip_exceptions", Taken: func(ctx context.Context) {
			if xs, err := gw.Store.ActiveExceptions(ctx, time.Now()); err == nil {
				gw.Released.Load(xs)
			}
		}},
		{Class: contract.ClassLogins, Name: "agent_tokens"},
	}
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
