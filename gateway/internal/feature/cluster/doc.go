// Package cluster is what the gateway knows of its group (ADR-0010,
// contracts/cluster.md): several gateways that share settings, blocks, logins,
// certificates and what they counted. What a feature shares it says itself
// (cluster.HasSharedValues, HasSharedTables, SharesBlocks and the like).
package cluster
