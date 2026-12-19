// Package cluster is the group of gateways of MVP-27 (DECISIONS D105,
// contracts/cluster.md): this node's key, its copy of the group's records in
// <data>/cluster/cluster.db, and the mesh that carries records from node to
// node.
//
// Guarantees:
//   - Nothing in the request path comes here. The gate reads its own memory;
//     this package hands it changes in the background.
//   - A peer that is away, slow or hostile costs the sync and nothing else:
//     every call has a deadline, every record is checked before it is
//     applied (contract/cluster.Roster.Check), and what fails is counted and
//     dropped.
//   - Without cluster.enabled nothing of this package runs: no file, no
//     listener, no connection.
package cluster
