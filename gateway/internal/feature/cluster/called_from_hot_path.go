package cluster

// CalledFromHotPath is what runs with every request. for_hot_path calls it.
type CalledFromHotPath interface {
	// InService: the balancer may send requests. False until this gateway has what
	// its group holds, and once it leaves.
	InService() bool
	// Leaving: this gateway left traffic and stops soon.
	Leaving() bool
}
