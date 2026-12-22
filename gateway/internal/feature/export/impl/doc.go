// Package impl: RecordExporter puts every record into one bounded queue per
// target, and a worker per target sends them in batches. A full queue drops the
// record and counts it. IP addresses are truncated unless export.ip_mode says
// otherwise.
package impl
