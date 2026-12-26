// Package storage keeps what the gateway knows on this server, in one SQLite file:
// schild.db in the data directory.
//
//   - Another module gets the open database, and cares about none of the rest.
//   - The file stays below retention.max_size_mb, and nothing in it gets older than the
//     settings allow.
//   - A new version of the gateway upgrades the file, and keeps a copy of the old one.
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
//   - Storage: a module finds it with FindRequired in Connect, and reads what it
//     has stored in Load. A build without this module is refused when a config loads.
//   - Storage.ChangeRetention changes how long data is kept while the gateway runs, and
//     Storage.RecordSettings notes for the charts that settings changed.
//   - OpenForReading: for a factory or a command of the host, which need something
//     before a module exists.
//   - PreflightChecks, of the factory: before a start `schild preflight` learns whether the
//     changed settings of the retention still apply, and whether the disk has room for all
//     the gateway may store.
//   - store is the open file: transactions, values under a key, the upgrade, the clean-up.
//     A feature describes its tables in internal/<name>_tables (table_definitions), and
//     store makes, cleans and shares them. Tables that more than one module works with
//     lie in store with their queries.
//   - retention has the settings that people change.
//
// # Implementation idea
//
//	Build    opens schild.db and upgrades it, for the first config only
//	Connect  the others take the open database
//	Load     the others read from it
//	Start    the clean-up and the check of the disk begin
//	Stop     the last module that stops closes schild.db
//
// Every config after the first gets the same open database (StorageState), so a reload
// interrupts no transaction and nobody has to look for the database again.
//
// # Implementation details
//
//   - retention shortens addresses, deletes what is too old, and then the oldest rows
//     until the file is small enough. It writes what it takes from people, such as an own
//     IP whose time is over, into the audit log.
//   - What people change of the retention counts where the config says nothing, and is shared with the group. retention.RuntimeConfigStore keeps it.
//   - The log of settings has an entry for each start and each change, by a sum over the
//     profile, of schild.behaviour and of schild.waf. One that changes nothing
//     has none.
//   - A group shares the values and tables of schild.db also with a gateway whose build lacks
//     the module they belong to (internal/for_cluster.go).
//   - diskbudget adds up all bounded files of the gateway and compares them with the
//     space on the disk. The monitoring shows the result as a hint.
//   - A config that is refused never comes to Stop. The StatePool closes the database then.
package storage
