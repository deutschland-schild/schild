//go:build !release

package core

import (
	"context"
	"encoding/json"
	"time"

	clusterimpl "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
	humancheck "github.com/deutschland-schild/schild/gateway/internal/feature/humancheck/impl"
)

// State is the group of this gateway, as the tests look into it.
func (a *App) State() *clusterimpl.ClusterState {
	s, _ := a.Group().(*clusterimpl.ClusterState)
	return s
}

// StateAlone knows what a group would share of this gateway. It has no node.
func (a *App) StateAlone() *clusterimpl.ClusterState {
	return clusterimpl.NewClusterState(a.core()).ServeAlone(a.forGroup())
}

// AgeHumanCheckKeys sets when the keys of the browser check were rotated
// (tests of the rotation). It goes the way of a value of the group.
func (a *App) AgeHumanCheckKeys(ctx context.Context, at time.Time) error {
	old, err := a.Store.Get(ctx, humancheck.StoreKey)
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
	return a.StateAlone().TakeSharedValue(ctx, humancheck.StoreKey, old, next)
}
