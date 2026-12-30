// Package cluster lets several gateways work as one group (ADR-0010, contracts/cluster.md).
//
// # Problem
//
// Behind a balancer a visitor can reach any of several gateways. A client that one of them
// blocked must not get in at the next one, and a rule changed on one must hold on all. So the
// gateways of a group share settings, blocks, logins, certificates and what they counted.
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
// What a feature shares it says itself, and this module asks it: ProvidesSharedValues,
// ProvidesSharedTables, ProvidesGroupExchanges, SharedBlocks, SharedCounts and the like. Most
// of it lies in internal/for_cluster.go of the feature. ForgetsErasedClients is told when another
// gateway erased a client. ProvidesLocalRulesText names what the group compares and never
// shares.
//
// The node starts with the first config and ends with the last one. Others find it with
// Cluster. Identity says who this gateway is in its group, and is empty for one that runs
// alone. Group is nil there:
//
//   - Records, Routes, Files: what is shared as records, and the certificates
//   - Status, Reasons, Erased: what the dashboard shows of the group
//
// ProvidesJobsOfGroup is for work that one gateway does for all. The hot path asks with
// CalledFromHotPath whether the balancer may send requests: not to a gateway that is not in step
// or that leaves.
//
// A group also changes the config of Caddy (internal/for_caddy_config.go): the certificates and the
// keys of TLS session tickets lie in the storage of the group, and a stop waits for running
// requests for a limited time. It refuses a listener that takes a PROXY header from anybody.
//
// The operator uses `schild cluster` on the host.
//
// # Implementation idea
//
//	 this gateway                                            the others
//	schild.db, files  -> loop of the shared things -> node -> mesh
//	schild.db, memory <- loop of the shared things <- node <- mesh
//	events, requests, counts, vitals   <- asked and told ->   mesh
//
// ClusterState holds the node and all that is known of the others. It outlives a reload.
// ClusterService is what one config has of it. The node with its key, its store cluster.db and
// its connections is the package mesh, which knows records and not what they mean.
//
//	Build of the first config   the gateway joins its group (JoinGroup)
//	Load of the first config    the node opens cluster.db and binds its port
//	Start of the first config   the node takes part
//	LeaveTraffic                the balancer sees 503, and the gateway serves on for a while
//	Stop of the last config     the node ends
//
// # Implementation details
//
//   - A key of schild.db that nobody names is shared as it is, so a value of a later build is
//     not lost on the way (shared_generic.go).
//   - A gateway shares what the modules of its build share. It keeps the records of everything
//     else and hands them on, so the group loses nothing. When a module comes back, its tables
//     and values first become what these records say (shared_modules.go).
//   - The gateways of a group can run different builds for a while. So a name, a hash or a
//     message of the mesh changes only together with contracts/cluster.md.
package cluster
