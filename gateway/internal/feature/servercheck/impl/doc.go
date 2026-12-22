// Package impl reads and receives reports of servers, and keeps them for the dashboard
// (contracts/host-check.md, sections 1, 3 and 5 to 7):
//
//		schild check --> report directory --> ImportLocalReports ----+
//		(a process of its own on the host)                           |
//		                                                             v
//		schild-agent --> agent listener --> verifyAndStoreReport --> HostInventory --> dashboard API
//		(app server)     (TLS, limits)                               ^
//		                                                             |
//		other gateway --> UpsertPeerReport --------------------------+
//
//	  - ImportLocalReports: once a minute, and when the dashboard asks. It only reads the
//	    directory
//	  - agent listener: an own port. Its limits bound what senders can cost
//	    (AgentListenerLimits), and its answer is never an instruction
//	  - verifyAndStoreReport: only a signature of an enrolled agent counts. An agent enrols
//	    with a one-time code, and an admin confirms its fingerprint
//	  - HostInventory: agents, the last reports per server and accepted findings, in
//	    schild.db
package impl
