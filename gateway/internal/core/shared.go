package core

import (
	"context"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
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
