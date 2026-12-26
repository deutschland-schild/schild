//go:build !release

package group_of_gateways

import (
	"context"
	"encoding/json"
	"time"

	clusterimpl "github.com/deutschland-schild/schild/gateway/feature/cluster/impl"
	"github.com/deutschland-schild/schild/gateway/feature/cluster/impl/mesh"
	"github.com/deutschland-schild/schild/gateway/feature/humancheck/humanchecktest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
)

// OneGroupHashKey makes every node started from now on hash under one key,
// whatever its group: for tests that run two groups in one process. It
// returns the function that ends it.
func OneGroupHashKey() func() {
	return clusterimpl.SetHashKey([16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
}

// ClusterOf is the group of gw, as the tests look into it, nil without cluster.enabled.
func ClusterOf(gw *core.Gateway) *clusterimpl.ClusterState {
	for _, m := range gw.RunningModules() {
		if m, ok := m.(*clusterimpl.ClusterService); ok {
			s, _ := m.Group().(*clusterimpl.ClusterState)
			return s
		}
	}
	return nil
}

// StateAlone knows what a group would share of this gateway. It has no node.
func StateAlone(gw *core.Gateway) *clusterimpl.ClusterState {
	state, err := clusterimpl.StateWithoutNode(gw.Core(), gw.RunningModules())
	if err != nil {
		panic(err) // the gateway runs with these modules
	}
	return state
}

// AgeHumanCheckKeys sets when the keys of the browser check were rotated
// (tests of the rotation). It goes the way of a value of the group.
func AgeHumanCheckKeys(ctx context.Context, gw *core.Gateway, at time.Time) error {
	old, err := apptest.DatabaseOf(gw).Get(ctx, humanchecktest.HumanCheckStoreKey)
	if err != nil {
		return err
	}
	var st humanchecktest.PersistentHumanCheckState
	if err := json.Unmarshal(old, &st); err != nil {
		return err
	}
	st.KeysRotatedAt = at
	next, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return StateAlone(gw).TakeSharedValue(ctx, humanchecktest.HumanCheckStoreKey, old, next)
}

// SetSharedSafety sets after how long the loop of the shared things works
// although nothing changed, and returns how to undo it.
func SetSharedSafety(d time.Duration) (undo func()) { return clusterimpl.SetSharedSafety(d) }

// OrderLock reports whether a lock of the certificate storage waits for the
// node to be in step (feature/cluster/impl/files.go).
var OrderLock = clusterimpl.IsOrderLock

// StateOf is a gateway in its group, nodeOf its node: nil without a group.
func StateOf(h *apptest.Harness) *clusterimpl.ClusterState { return ClusterOf(h.Gateway) }

func NodeOf(h *apptest.Harness) *mesh.Node {
	if s := ClusterOf(h.Gateway); s != nil {
		return s.Node()
	}
	return nil
}
