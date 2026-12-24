package impl

import (
	"context"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// SharedValues are how long people keep data, each field as one entry, and the key behind the
// pseudonyms of clients in the agent API. The agent API reads the key at its first call: a
// gateway that served agents before it joined names clients its own way until its next start.
func (s *StorageService) SharedValues() []cluster.SharedValue {
	return []cluster.SharedValue{{Key: retention.StoreKey, Depth: 1, Take: s.takeRetentionOfGroup}, {Key: store.AgentPseudonymKey, Whole: true}}
}

// SharedTables are the tokens of the agents. They lie in the storage with their queries.
func (*StorageService) SharedTables() []cluster.SharedTable {
	return []cluster.SharedTable{{Class: contract.ClassLogins, Name: "agent_tokens"}}
}

// ValuesOfAbsentModules are those of schild.waf. A build without it has no other module that
// could, and the storage has the values in schild.db.
func (s *StorageState) ValuesOfAbsentModules() []cluster.SharedValue {
	return []cluster.SharedValue{{Key: waf.RuntimeConfigKey, Depth: 2, Take: s.takeRulesSwitchOfGroup}, {Key: waf.RuleOwnersKey, Depth: 1},
		{Key: waf.RuleExceptionsKey, NameItem: waf.NameExceptionGrant}}
}

// TablesOfAbsentModules are the tables of schild.db that a group has in common.
func (*StorageState) TablesOfAbsentModules() []cluster.SharedTable {
	return []cluster.SharedTable{
		{Class: contract.ClassAccess, Name: "allowlist"},
		{Class: contract.ClassAccess, Name: "ip_exceptions"},
		{Class: contract.ClassAccess, Name: "rule_decisions"},
		{Class: contract.ClassLogins, Name: "users"},
		{Class: contract.ClassLogins, Name: "sessions"},
	}
}

// takeRulesSwitchOfGroup: when the group switches a rule repository on, the hot path refuses
// the requests, because nothing in this build inspects them (RulesOff).
func (s *StorageState) takeRulesSwitchOfGroup(ctx context.Context, old, shared []byte) error {
	if err := s.database.Swap(ctx, waf.RuntimeConfigKey, old, shared); err != nil {
		return err
	}
	s.rulesSwitchedOn.Store(len(waf.SwitchedOn(shared)) > 0)
	return nil
}

// RulesOff is hot_path.HasRulesSwitch. The hot path asks only in a build without schild.waf.
func (s *StorageState) RulesOff() bool { return !s.rulesSwitchedOn.Load() }
