// Package jobs does work once per period, such as a rotation of keys or a summary by mail:
// on a single gateway once for that gateway, in a group once for the whole group.
//
// Done by every gateway for itself, a group would send a mail as often as it has members.
// Done by one chosen gateway, nobody would do it while that one is away.
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
// Nobody calls this module. A module with such work implements ProvidesGroupJobs, and never asks
// whether there is a group:
//
//	func (s *HumanCheckService) GroupJobs() []jobs.GroupJob
//
// A job runs at least once per period, not exactly once: a run that broke off is taken up
// again. It asks Run.Done before each item and calls Run.Note after it, and then does only
// what is missing.
//
// # Implementation idea
//
// Every gateway looks at every job once a second. What was done lies in notes, and a lead
// decides who may run. In a group both come from schild.cluster (cluster.ProvidesJobsOfGroup):
//
//	                 single gateway      group
//	JobNotes         schild.db           records of the group, every node has them
//	JobLead          always              the node that keeps the locks of the group
//
//	look --> due by the notes? --> leads? --> lock --> look again --> run --> note
//
// # Implementation details
//
//   - Notes: the start of the latest run, its period, the latest finished period, and each
//     item that is done. So a restart runs nothing twice.
//   - While a run works it says so. When it is silent for Schedule.Grace, it broke off, and
//     whoever leads then takes it up again.
//   - In a group whose nodes cannot reach each other a job may run on both sides.
//   - A reload does not break off a run (internal.JobsState). Each look asks the module of the
//     config that runs.
//   - The jobs start after the node of the group and end before it: it keeps their notes.
//   - A build without this module does no such work. The keys of humancheck then change only
//     when a single gateway starts, and never in a group.
package jobs
