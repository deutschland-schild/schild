package table_definitions

import (
	"fmt"
	"slices"
	"strings"
)

var registered []TablesOfFeature

// Register adds the tables of a feature to the build. The package caddymodule of the feature
// calls it in init, so that a build has the tables of the modules it imports. A name that is
// registered twice, or a description without a name or a baseline, is a mistake in the build and
// panics.
func Register(tables TablesOfFeature) {
	if tables.Name == "" || strings.TrimSpace(tables.Baseline) == "" {
		panic(fmt.Sprintf("table_definitions: the tables of %q have no name or no baseline", tables.Name))
	}
	for _, m := range tables.Migrations {
		if m.Name == "" || strings.TrimSpace(m.SQL) == "" {
			panic(fmt.Sprintf("table_definitions: a migration of %s has no name or no SQL", tables.Name))
		}
	}
	for _, other := range registered {
		if other.Name == tables.Name {
			panic("table_definitions: the tables of " + tables.Name + " are registered twice")
		}
	}
	registered = append(registered, tables)
	slices.SortFunc(registered, func(a, b TablesOfFeature) int { return strings.Compare(a.Name, b.Name) })
}

// Registered are the tables of the features of this build, by name.
func Registered() []TablesOfFeature { return slices.Clone(registered) }
