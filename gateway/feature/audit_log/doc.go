// Package audit_log is the audit log of a gateway (FEAT-16, contracts/audit.md): who changed
// what, when, through which way, and what it was before.
//
//   - No change without its entry: when the entry cannot be written, the change is not made.
//   - An entry names what changed, and never a secret.
//   - schild.db may lose old data to its size cap. The audit log may not.
//   - A command on the host changes things while the gateway is stopped, and leaves its entry
//     too.
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
//   - AuditLog: a module finds it in Connect. In a build without this module it is NoAuditLog,
//     and a change is made without an entry, still in one transaction.
//   - Origin: who answers a call puts into the context where the call comes from (WithOrigin).
//     The code that makes the change takes it from there.
//   - SharedEntries: the group hands the entries on through it.
//   - Package outbox: a command on the host writes its entries with it.
//   - modules.RecordsAppliedConfig: the core tells which config came into force.
//
// `schild audit` prints the entries on the host. The contract of an entry (what is recorded,
// what a viewer sees, what its age deletes) is contract/audit; nothing here decides it again.
//
// # Implementation idea
//
// The entry has to be in one transaction with the change, which lies in schild.db, and it has
// to be kept in a file of its own, audit.db. So it goes there in two steps:
//
//	change + entry --> outbox in schild.db --> Move --> audit.db --> audit_log.output
//	                   (one transaction)                (a copy, one line of JSON each)
//
// Reading looks at both, so an entry is on the first page at once. The id of an entry makes a
// second move harmless.
//
// # Implementation details
//
//   - AuditLogState has the file and the loop that moves. It outlives a reload, and the last
//     config closes it in StopSlotAuditLog, after everybody who may still write.
//   - The core loads the modules in the order of their StartSlot, so audit.db is open before
//     another module reads what it has stored.
//   - An audit.db that cannot be read is renamed and never deleted. A new log starts, and its
//     first entry says why (audit.start).
//   - Refused calls are counted in memory and written with their minute: a flood of them must
//     not fill the file.
//   - config.apply names the settings that changed. Their values are never stored,
//     only a digest with a key that is drawn for each log.
package audit_log
