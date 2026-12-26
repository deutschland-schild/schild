package internal

import (
	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/storage/retention"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// SharedValues are how long people keep data, each field as one entry, and the key behind the
// pseudonyms of clients in the agent API. The agent API reads the key at its first call: a
// gateway that served agents before it joined names clients its own way until its next start.
func (s *StorageService) SharedValues() []cluster.SharedValue {
	return []cluster.SharedValue{{Key: retention.StoreKey, Depth: 1, Take: s.takeRetentionOfGroup}, {Key: store.AgentPseudonymKey, Whole: true}}
}

// SharedTables are the shared ones among the tables of the storage. Every build has them, also
// one without the modules that work with them. A module that holds one in memory names it too,
// to be told of new rows.
func (*StorageService) SharedTables() []cluster.SharedTable {
	return []cluster.SharedTable{
		{Class: contract.ClassAccess, Name: "allowlist"},
		{Class: contract.ClassAccess, Name: "ip_exceptions"},
		{Class: contract.ClassLogins, Name: "agent_tokens"},
	}
}
