package cluster

import (
	"context"
)

// ProvidesSharedTables is a module with tables the gateways of a group share.
type ProvidesSharedTables interface {
	SharedTables() []SharedTable
}

// SharedTable is a table of schild.db that every gateway of a group has. Each row
// is an entry, as those of a SharedValue.
type SharedTable struct {
	// Class is the class of its records (contracts/cluster.md): ClassAccess or
	// ClassLogins.
	Class string
	// Name is its name in store.DumpShared, which knows its columns and which of
	// them name a row.
	Name string
	// Taken puts rows of other gateways in force, once they are stored. nil:
	// whoever needs them reads the table.
	Taken func(ctx context.Context)
}
