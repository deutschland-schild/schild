// Package impl keeps this gateway in step with its group.
//
//	 this gateway                                            the others
//	schild.db, files  -> loop of the shared things -> node -> mesh
//	schild.db, memory <- loop of the shared things <- node <- mesh
//	events, requests, counts, vitals   <- asked and told ->   mesh
//
// ClusterState holds the node and all that is known of the others. It outlives a
// reload. ClusterService is what one config has of it. The node with its key, its store
// cluster.db and its connections is the package mesh, which knows records and not what
// they mean.
//
// What the group shares comes from the modules (modules.HasSharedValues,
// HasSharedTables, SharesBlocks, SharesCounts, HostReports). A key of schild.db that
// nobody names is shared as it is, so a value of a later build is not lost on the way
// (shared_generic.go).
//
// The gateways of a group can run different builds for a while. So a name, a hash or a
// message of the mesh changes only together with contracts/cluster.md.
package impl
