//go:build !release

// Package clustertest is what the tests of others need of the group of gateways
// (CODING_GUIDELINES.md, section 8). TEST ONLY.
package clustertest

import (
	"time"

	"github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/cluster/internal"
	"github.com/deutschland-schild/schild/gateway/feature/cluster/internal/mesh"
)

// ClusterService is the service of the module.
type ClusterService = internal.ClusterService

// ClusterState is the part of a gateway in its group, and outlives a reload.
type ClusterState = internal.ClusterState

// ClusterStateWithoutNode says what a gateway with these modules would share, and is in no group.
func ClusterStateWithoutNode(core modules.SchildCore, builtModules modules.BuiltModules) (*ClusterState, error) {
	return internal.StateWithoutNode(core, builtModules)
}

// NamedListCodec takes a list of named items apart and puts it together again.
func NamedListCodec(name func(item []byte) (string, bool, error)) (split func([]byte) (map[string][]byte, error), join func([]byte, map[string][]byte, []string) ([]byte, error)) {
	return internal.NamedCodec(name)
}

// IsCertificateOrderLock reports whether a lock of the certificate storage guards an order at the
// certificate authority.
func IsCertificateOrderLock(name string) bool {
	return internal.IsOrderLock(name)
}

// SetGroupHashKey makes every node started from now on hash under key, whatever its group.
func SetGroupHashKey(key [16]byte) (undo func()) {
	return internal.SetHashKey(key)
}

// SetSharedSafetyInterval sets after how long the group looks at the shared things although nothing
// changed.
func SetSharedSafetyInterval(interval time.Duration) (undo func()) {
	return internal.SetSharedSafety(interval)
}

// MeshNode is a gateway in its group.
type MeshNode = mesh.Node

// MeshNodeOptions are the options of a MeshNode.
type MeshNodeOptions = mesh.Options

// OpenMeshNode loads the node of a data directory.
func OpenMeshNode(options MeshNodeOptions) (*MeshNode, error) {
	return mesh.Open(options)
}

// ConfigureMeshNode lets a node into the group of secret, under its name and address.
func ConfigureMeshNode(dir, name, address string, secret []byte, now func() time.Time) (group string, moved *mesh.Moved, err error) {
	return mesh.Configure(dir, name, address, secret, now)
}

// RemoveMeshNode ends the membership of a node, named by its name or id.
func RemoveMeshNode(dir, who string, now func() time.Time) (cluster.Entry, error) {
	return mesh.Remove(dir, who, now)
}

// MeshDir is where a node keeps its key and the records of the group.
func MeshDir(dataDir string) string {
	return mesh.Dir(dataDir)
}

// NewGroupSecret makes the secret of a group.
func NewGroupSecret() (string, error) {
	return mesh.NewSecret()
}

// ReadGroupSecret reads the secret of a group from its file.
func ReadGroupSecret(path string) ([]byte, error) {
	return mesh.ReadSecret(path)
}
