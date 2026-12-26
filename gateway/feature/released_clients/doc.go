// Package released_clients knows the clients that the operator let in again.
//
// # Problem
//
// schild blocks a visitor by mistake now and then. The operator releases the client in the
// dashboard, and from then on the sources that blocked it leave it alone, for a time: the
// next request must not start the same block again.
//
// A client is an IPv4 address or an IPv6 /64, as for incidents and blocks.
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
//   - ReleasedClients answers for a request, a block or a firewall whether a client is
//     released. The answer comes from memory.
//   - EditsReleasedClients is for those who change the exceptions in schild.db.
//
// In a build without this module no client is released (NoReleasedClients).
//
// # Implementation idea
//
//	dashboard --> exceptions in schild.db --> Reload --+
//	    |                                              +--> ReleasedClientsState <-- Has (each request)
//	    +--> Add --------------------------------------+
//
// # Implementation details
//
//   - Exceptions are read again every minute. That also drops those whose time is over.
//   - The gateways of a group share the exceptions. Those taken from the group are in force at
//     once.
//   - When they cannot be read, the ones before stay in force.
package released_clients
