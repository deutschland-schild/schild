//go:build !release

package core

import (
	"context"
	"encoding/json"
	"time"

	clusterimpl "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
	humancheck "github.com/deutschland-schild/schild/gateway/internal/feature/humancheck/impl"
)

// OneGroupHashKey makes every node started from now on hash under one key,
// whatever its group: for tests that run two groups in one process. It
// returns the function that ends it.
func OneGroupHashKey() func() {
	return clusterimpl.SetHashKey([16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
}

func init() { setGroupHashKey = clusterimpl.SetHashKey }

// State is the group of this gateway, as the tests look into it.
func (gw *Gateway) State() *clusterimpl.ClusterState {
	for _, m := range gw.RunningModules() {
		if m, ok := m.(*clusterimpl.ClusterService); ok {
			s, _ := m.Group().(*clusterimpl.ClusterState)
			return s
		}
	}
	return nil
}

// Group is State under the name the tests of the traffic use, nil without cluster.enabled.
func (gw *Gateway) Group() *clusterimpl.ClusterState { return gw.State() }

// StateAlone knows what a group would share of this gateway. It has no node.
func (gw *Gateway) StateAlone() *clusterimpl.ClusterState {
	state, err := clusterimpl.StateWithoutNode(gw.core(), gw.modules.Load().running)
	if err != nil {
		panic(err) // the gateway runs with these modules
	}
	return state
}

// AgeHumanCheckKeys sets when the keys of the browser check were rotated
// (tests of the rotation). It goes the way of a value of the group.
func (gw *Gateway) AgeHumanCheckKeys(ctx context.Context, at time.Time) error {
	old, err := gw.database().Get(ctx, humancheck.StoreKey)
	if err != nil {
		return err
	}
	var st humancheck.PersistentHumanCheckState
	if err := json.Unmarshal(old, &st); err != nil {
		return err
	}
	st.KeysRotatedAt = at
	next, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return gw.StateAlone().TakeSharedValue(ctx, humancheck.StoreKey, old, next)
}
