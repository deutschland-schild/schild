package modules

import (
	"context"
)

// What the core still does for single features, because the job has no place of its
// own yet: the changes of the settings and the released clients. TEMPORARY (RFC-0153,
// phase 4): each struct leaves this file with its job.

// ForWAF is what the app does for the module schild.waf. TEMPORARY: until the
// log of config changes and the released clients have a place of their own.
type ForWAF struct {
	// OnLocal is called with the text of rules.d after it changed.
	OnLocal func(text string)
}

// ForHotPath is what the core keeps for the gate. TEMPORARY: until the summaries
// belong to a module, and the rules answer for themselves in a build without them (RFC-0174).
type ForHotPath struct {
	// RulesOff: the operator switched every rule repository off, in a build without the
	// module that has them.
	RulesOff func() bool
}

// ForCluster is what the core does for the group of gateways. TEMPORARY: until the
// released clients and the retention are modules, and every module shares and
// erases what is its own.
type ForCluster struct {
	// SharedValues and SharedTables are what the core shares, said as a module says it.
	SharedValues func() []ValueForGroup
	SharedTables func() []TableForGroup
	// Retired are values an earlier build shared. This one neither hands them over nor
	// takes them.
	Retired map[string]bool
	// LoadedConfig are schild.yaml and the rules of rules.d as they were loaded last.
	LoadedConfig func() (schildYAML []byte, localRules string)
}

// ValueForGroup is a cluster.SharedValue, which says what its fields mean.
type ValueForGroup struct {
	Key      string
	Depth    int
	NameItem func(item []byte) (name string, valid bool, err error)
	Whole    bool
	Take     func(ctx context.Context, old, value []byte) error
}

// TableForGroup is a cluster.SharedTable.
type TableForGroup struct {
	Class string
	Name  string
	Taken func(ctx context.Context)
}

// ForAgentAPI is what the app does for the agent API in place of features that
// are no modules yet: the released clients. TEMPORARY (RFC-0153, phase 4).
type ForAgentAPI struct {
	// ConfigVersion is the hash of schild.yaml and rules.d as loaded.
	ConfigVersion func() string
}
