package internal

import (
	"testing"

	"github.com/deutschland-schild/schild/gateway/feature/cluster/config"
)

// The hot path keeps the service of a config, and the node changes under it. A gateway without
// a group stays in service, whatever the state of the module says.
func TestServiceFollowsTheNode(t *testing.T) {
	state := &ClusterState{}
	inGroup, alone := NewClusterService(config.ClusterConfig{Enabled: true}, state), NewClusterService(config.ClusterConfig{}, state)
	if inGroup.Leaving() {
		t.Error("the node leaves before it was asked to")
	}
	state.draining.Store(true)
	if inGroup.InService() || !inGroup.Leaving() {
		t.Errorf("a node that drains: in service %v, leaving %v", inGroup.InService(), inGroup.Leaving())
	}
	if !alone.InService() || alone.Leaving() {
		t.Errorf("a gateway alone: in service %v, leaving %v", alone.InService(), alone.Leaving())
	}
}
