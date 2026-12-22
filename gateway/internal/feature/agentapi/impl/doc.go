// Package impl answers the agent API:
//
//	call --> host, token --> limits --> routes --> answer --> call log
//	             |             |          ^
//	          403, 401        429     own operations and those of other modules
//
// The first two refuse a call before an operation runs.
//
//   - host, token: a call from a browser or for another host is refused. A call without
//     a valid token learns nothing
//   - limits: calls in a minute, calls at once, and changes in an hour, for each token
//   - routes: an operation that writes checks the scope of its token itself and gives its
//     change an origin in the audit log
//   - answer: kept back until it is complete, at most 1 MiB. Streams go out at once and
//     end when their token is revoked
//   - call log: written in the background. When its queue is full, the row is dropped
//
// The dashboard switches the API on and off (persistentSwitchState). The switch, the limits
// and the calls that wait for the log lie in AgentAPIState and outlive a reload.
package impl
