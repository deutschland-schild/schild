package for_hot_path

import "testing"

type node struct{ inService, leaving bool }

func (n *node) InService() bool { return n.inService }
func (n *node) Leaving() bool   { return n.leaving }

// The hot path keeps the stage of a config, and the node changes under it.
func TestGroupStageFollowsTheNode(t *testing.T) {
	n := &node{}
	stage := NewGroupStage(n)
	for _, now := range []node{{}, {inService: true}, {leaving: true}} {
		*n = now
		if stage.InService() != now.inService || stage.Leaving() != now.leaving {
			t.Errorf("in service %v, leaving %v; the node says %+v", stage.InService(), stage.Leaving(), now)
		}
	}
}
