// Package table_definitions is how a feature describes its tables in schild.db to the
// storage. The package internal/<name>_tables of the feature holds the description, and the storage
// makes, cleans, erases and shares the rows without knowing what they mean.
//
// It holds data and no functions, and imports nothing: store reads the descriptions of all
// features, and every feature imports store for its queries.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package table_definitions

// TablesOfFeature are the tables of one feature.
type TablesOfFeature struct {
	// Baseline is the SQL that makes them in the first version of schild.db. It never
	// changes: a later change is a migration of store, because the file has one version.
	Baseline string
	Shared   []SharedTable
	Ending   []EndingRows
	OfClient []RowsOfClient
}

// SharedTable is a table whose rows are the same on every gateway of a group
// (cluster.SharedTable names it).
type SharedTable struct {
	Name string
	// Columns are the ones that are shared. Those that name a row come first, and there are
	// KeyColumns of them.
	Columns    []string
	KeyColumns int
}

// EndingRows are rows whose time is over at some point. The clean-up deletes them then.
type EndingRows struct {
	Table string
	// EndColumn holds the end, in milliseconds since 1970.
	EndColumn string
}

// RowsOfClient are rows about one client. They go when everything about an address of the
// client is deleted (Art. 17 GDPR).
type RowsOfClient struct {
	Table string
	// ClientColumn holds an IPv4 address, or the first address of the /64 for IPv6.
	ClientColumn string
}
