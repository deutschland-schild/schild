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
//     store makes, cleans and shares the tables of every feature of the build. Tables that
//     more than one module works with lie in store with their queries.
//   - table_definitions.Register: how a feature brings its tables along. Its package
//     caddymodule calls it in init, with the description from internal/<name>_tables. A module
//     of a third party does the same.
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
//   - The tables of each feature have a version of their own, in the table tables_of_features
//     of schild.db. The version of the file itself is that of the tables of the storage. A
//     feature that is new to a file gets its tables at the next start of the gateway. A build
//     without a feature leaves its tables and their version alone, and the clean-up still
//     deletes there what ended or is about a client that is erased (store/feature_versions.go).
//   - retentionJob shortens addresses, deletes what is too old, and then the oldest rows
//     until the file is small enough. It writes what it takes from people, such as an own
//     IP whose time is over, into the audit log.
//   - What people change of the retention counts where the config says nothing, and is shared with the group. retention.RuntimeConfigStore keeps it.
//   - The log of settings has an entry for each start and each change, by a sum over the
//     profile, of schild.behaviour and of schild.waf. One that changes nothing
//     has none.
//   - The allowlist, the released clients and the tokens of the agents lie in tables of the
//     storage. A group shares them also with a gateway whose build lacks the modules that
//     work with them (internal/for_cluster.go).
//   - diskbudget adds up all bounded files of the gateway and compares them with the
//     space on the disk. The monitoring shows the result as a hint.
//   - A config that is refused never comes to Stop. The StatePool closes the database then.
package storage
