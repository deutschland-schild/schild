//go:build !release

package core_test

import (
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	clusterimpl "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl/mesh"
)

// stateOf is a gateway in its group, nodeOf its node: nil without a group.
func stateOf(h *apptest.Harness) *clusterimpl.ClusterState { return h.App.State() }

func nodeOf(h *apptest.Harness) *mesh.Node {
	if s := h.App.State(); s != nil {
		return s.Node()
	}
	return nil
}
