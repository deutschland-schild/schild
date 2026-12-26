// Package table_definitions is how a feature describes its tables in schild.db to the
// storage. The package internal/<name>_tables of the feature holds the description, the package
// caddymodule registers it (Register), and the storage makes, changes, cleans, erases and shares
// the rows without knowing what they mean.
//
// It imports nothing of Schild: store reads the descriptions of all features of the build, and
// every feature imports store for its queries. A module of a third party registers its tables the
// same way.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package table_definitions

// TablesOfFeature are the tables of one feature.
type TablesOfFeature struct {
	// Name is the name of the feature, as in its Caddy module: waf for schild.waf. schild.db
	// keeps the version of the tables under it, so it never changes.
	Name string
	// Baseline is the SQL that makes version 1 of the tables. It never changes after a release:
	// a later change is a migration.
	Baseline string
	// Migrations are the steps after the baseline, in order. The first makes version 2. A new
	// file gets the baseline and every step. A step is never edited, moved or removed after a
	// release.
	Migrations []Migration
	Shared     []SharedTable
	Ending     []EndingRows
	OfClient   []RowsOfClient
}

// Migration is one step from a version of the tables to the next.
type Migration struct {
	Name string
	// SQL works on the rows of every earlier version, and names the tables of this feature only:
	// a build may lack the others.
	SQL string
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
//
// schild.db keeps EndingRows and RowsOfClient of a feature as JSON, so that they are deleted also
// by a build that lacks the feature.
type EndingRows struct {
	Table string `json:"table"`
	// EndColumn holds the end, in milliseconds since 1970.
	EndColumn string `json:"end_column"`
}

// RowsOfClient are rows about one client. They go when everything about an address of the
// client is deleted (Art. 17 GDPR).
type RowsOfClient struct {
	Table string `json:"table"`
	// ClientColumn holds an IPv4 address, or the first address of the /64 for IPv6.
	ClientColumn string `json:"client_column"`
}
