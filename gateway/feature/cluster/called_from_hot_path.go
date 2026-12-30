package cluster

// CalledFromHotPath is what runs with every request. It says whether this gateway takes traffic
// from the balancer of its group.
type CalledFromHotPath interface {
	// InService: the balancer may send requests. It is false until the gateway has the state of
	// the group, and while it leaves.
	InService() bool
	// Leaving: the gateway stops soon. Every answer then asks the client to close the
	// connection.
	Leaving() bool
}

// NoCluster is a gateway alone: always in service. It stands for the module in a build without it.
var NoCluster CalledFromHotPath = alone{}

func (alone) InService() bool { return true }

func (alone) Leaving() bool { return false }
