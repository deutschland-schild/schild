package monitoring

import (
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// Monitoring is the module that counts the requests, samples the server and
// keeps the single requests. Both answers are the same through every reload.
type Monitoring interface {
	// Numbers is nil while monitoring.enabled is false, and when the numbers
	// cannot be stored: the gateway serves all the same.
	Numbers() Numbers
	// Requests is nil without Numbers and while monitoring.requests is off.
	Requests() Requests
}

// Numbers are the counted requests and the samples of the server.
type Numbers interface {
	Monitor
	CountsRequests
	SharesMetrics
	// SetStorageBudget hands over the last check of the disk budget (ADR-0011),
	// which the monitoring shows as a hint.
	SetStorageBudget(b StorageBudget)
}

// Requests are the single requests of the last hours or days.
type Requests interface {
	reqring.Requests
	SharesRequests
}

// CountsRequests is the module that counts the requests (FEAT-11). In a reload
// the instance of the config before counts its last ones: none is lost and none
// counts twice.
type CountsRequests interface {
	// Record is told of every finished request, once. It never waits for a disk
	// and keeps nothing of q.
	Record(q Request)
}
