// Package cluster is the group of gateways (MVP-27, contracts/cluster.md):
// this node's key, its copy of the group's records in cluster.db, and the
// mesh that carries records from node to node.
//
// Nothing in the request path comes here: the gate reads its own memory and
// this package hands it changes in the background. Every call has a deadline,
// every record is checked before it is applied, and without cluster.enabled
// nothing of this package runs.
package cluster
