package test_config

import (
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// testGroup stands in for the module schild.cluster.
type testGroup struct {
	cluster.HasGroup
	who cluster.Identity
}

// Group is the module schild.cluster for others: it says who the gateway is, and has no node.
func Group(who cluster.Identity) modules.SchildService { return testGroup{cluster.Alone, who} }

func (g testGroup) Identity() cluster.Identity { return g.who }

func (testGroup) StartSlot() modules.StartSlot { return modules.StartSlotCluster }

func (testGroup) StopSlot() modules.StopSlot { return modules.StopSlotCluster }

func (testGroup) Start() {}

func (testGroup) Stop() {}

var (
	_ modules.SchildService = testGroup{}
	_ cluster.HasGroup      = testGroup{}
)
