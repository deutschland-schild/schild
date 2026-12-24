package impl

import (
	"errors"
	"fmt"
	"log/slog"
	"os"

	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl/mesh"
)

// Join takes a node set up by configuration into its group (cluster.secret_file).
func Join(settings *config.ClusterConfig, nodeName, dataDir string, log *slog.Logger) (who group.Identity, err error) {
	dir := mesh.Dir(dataDir)
	host, _ := os.Hostname()
	who.Name = settings.MemberName(nodeName, host)
	if settings.SecretFile != "" {
		// The same files were deployed to every node.
		secret, err := mesh.ReadSecret(settings.SecretFile)
		if err != nil {
			return who, fmt.Errorf("cluster: the node is not set up (%w); deploy the group secret to cluster.secret_file (schild cluster secret makes one), or set cluster.enabled false", err)
		}
		_, moved, err := mesh.Configure(dir, who.Name, settings.Address(), secret, nil)
		if moved != nil {
			log.Warn("cluster: cluster.secret_file names another group than this node was in: it moved there and took along what it held. The other nodes follow when they start with the same file",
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
