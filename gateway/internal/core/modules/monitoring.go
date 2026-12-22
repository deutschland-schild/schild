package modules

import (
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// What the monitoring (FEAT-11) and those that show its numbers know of each
// other. The gate hands it the requests (CountsRequests).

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
	monitoring.Monitor
	CountsRequests
	SharesMetrics
	// SetStorageBudget hands over the last check of the disk budget (ADR-0011),
	// which the monitoring shows as a hint.
	SetStorageBudget(b monitoring.StorageBudget)
}

// Requests are the single requests of the last hours or days.
type Requests interface {
	reqring.Requests
	SharesRequests
}

// ForMonitoring is what the monitoring reads of the gate and the store, and who
// follows the requests. TEMPORARY: until the evaluation slots and the size limit
// of schild.db belong to modules, and RequestObservers are asked by the monitoring
// itself.
type ForMonitoring struct {
	// EvalSlots are the WAF evaluations that run and how many may.
	EvalSlots func() (used, most int64)
	// StoreCapUnreachable: schild.db stays above retention.max_size_mb although
	// everything that may go is gone.
	StoreCapUnreachable func() bool
	// Served is called with every request this gateway served itself, while it is
	// served. It must not wait.
	Served func(reqring.Entry)
}
