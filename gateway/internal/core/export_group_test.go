//go:build !release

package core

import (
	"context"
	"encoding/json"
	"time"

	clusterconfig "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/config"
	clusterimpl "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
	humancheck "github.com/deutschland-schild/schild/gateway/internal/feature/humancheck/impl"
)

// State is the group of this gateway, as the tests look into it.
func (gw *Gateway) State() *clusterimpl.ClusterState {
	s, _ := gw.Group().(*clusterimpl.ClusterState)
	return s
}

// StateAlone knows what a group would share of this gateway. It has no node.
func (gw *Gateway) StateAlone() *clusterimpl.ClusterState {
	state := clusterimpl.NewClusterState(gw.core(), clusterconfig.ClusterConfig{}).ServeAlone(gw.forGroup())
	service := clusterimpl.NewClusterService(true, state)
	if err := service.Connect(gw.modules.Load().running); err != nil {
		panic(err) // the gateway runs with these modules
	}
	service.TakeOver()
	return state
}

// AgeHumanCheckKeys sets when the keys of the browser check were rotated
// (tests of the rotation). It goes the way of a value of the group.
func (gw *Gateway) AgeHumanCheckKeys(ctx context.Context, at time.Time) error {
	old, err := gw.Store.Get(ctx, humancheck.StoreKey)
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
