package impl

import (
	"errors"
	"fmt"
	"os"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl/mesh"
)

// JoinGroup makes the state of a gateway, which takes it into the group of
// cluster.secret_file. Without cluster.enabled the gateway is alone. An error refuses the
// start: with cluster.enabled a gateway never runs alone.
func JoinGroup(core modules.SchildCore, settings config.ClusterConfig) (*ClusterState, error) {
	s := newClusterState(core, settings)
	if !settings.Enabled {
		return s, nil
	}
	var err error
	if s.identity, err = join(core, &settings); err != nil {
		return nil, err
	}
	if testHashKey != nil && s.identity.HashKey != nil {
		s.identity.HashKey = testHashKey
	}
	return s, nil
}

// testHashKey, in tests, takes the place of the hash key of every group, for tests that run
// nodes of two groups in one process: the keyed hashes of behaviour are one per process
// (behaviour_engine.SetHashKey), so a second group would break the tables of the first.
var testHashKey *[16]byte

// join writes nothing when the node is in this group already, with this name and address.
func join(core modules.SchildCore, settings *config.ClusterConfig) (who group.Identity, err error) {
	dir := mesh.Dir(core.DataDir)
	host, _ := os.Hostname()
	who.Name = settings.MemberName(core.Config().NodeName, host)
	if settings.SecretFile != "" {
		// The same files were deployed to every node.
		secret, err := mesh.ReadSecret(settings.SecretFile)
		if err != nil {
			return who, fmt.Errorf("cluster: the node is not set up (%w); deploy the group secret to cluster.secret_file (schild cluster secret makes one), or set cluster.enabled false", err)
		}
		_, moved, err := mesh.Configure(dir, who.Name, settings.Address(), secret, nil)
		if moved != nil {
			core.Log.Warn("cluster: cluster.secret_file names another group than this node was in: it moved there and took along what it held. The other nodes follow when they start with the same file",
				"from", moved.From, "to", moved.To, "records", moved.Carried, "left", moved.Skipped, "old_directory", moved.Aside)
		}
		switch {
		case errors.Is(err, mesh.ErrRemovedSelf):
			// A removed node serves with the state it has and shares
			// nothing, as it did before its stop (ClusterState.startNode).
		case err != nil:
			return who, fmt.Errorf("cluster: the node is not set up from cluster.secret_file (%w); the cluster directory %s stays as it was. Fix the cause, or set cluster.enabled false", err, dir)
		}
	}
	node, err := mesh.ReadIdentity(dir)
	switch {
	case errors.Is(err, mesh.ErrNoGroup):
		// ClusterState.Open refuses it, and says how to set the node up.
	case err != nil:
		return who, errDoesNotOpen(err, dir)
	default:
		who.NodeID, who.HashKey = node.ID, node.HashKey
	}
	return who, nil
}

// errDoesNotOpen says what to do about a cluster directory that is there and cannot be used.
func errDoesNotOpen(err error, dir string) error {
	return fmt.Errorf("cluster: the node does not open (%w): a node key that does not load belongs to its owner alone (chmod 0600 node.key) or, when it is broken, goes with its cluster directory (%s), which the next start makes anew from cluster.secret_file; or set cluster.enabled false", err, dir)
}
