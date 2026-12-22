//go:build !release

package app_test

import (
	"github.com/deutschland-schild/schild/gateway/internal/app"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/cluster"
)

// stateOf is a gateway in its group, nodeOf its node: nil without a group.
func stateOf(h *apptest.Harness) *app.ClusterState { return h.App.State() }

func nodeOf(h *apptest.Harness) *cluster.Node {
	if s := h.App.State(); s != nil {
		return s.Node()
	}
	return nil
}
