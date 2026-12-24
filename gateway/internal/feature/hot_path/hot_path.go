package hot_path

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// HotPath is the service of the module, as the core asks for it. The core finds it with
// modules.FindRequired, so a build without the module is refused: nothing would check the
// requests.
type HotPath interface {
	modules.SchildService
	// TakeOver is called when the config of this service comes into force, after every
	// service got its settings. The requests that come from then on meet the modules of
	// this config. One that is on its way keeps those it began with.
	TakeOver()

	// Loaded reports whether requests can be inspected: there are rules, or the operator
	// wants none.
	Loaded() bool
	// Ready is Loaded, and in a group this gateway is in service.
	Ready() bool

	// EvaluationSlots are the limits of the inspections that run at once.
	EvaluationSlots() EvaluationSlots
	// ProxyMissing: requests come through a proxy that ingress.trusted_proxies does not
	// name (FEAT-01).
	ProxyMissing(now time.Time) bool

	// QueueIncident has an incident stored in the background. TEMPORARY, as
	// FlushIncidents: until a module holds the incidents (RFC-0174).
	QueueIncident(incident *store.Incident)
	// FlushIncidents stores the incidents in the queue, until ctx ends.
	FlushIncidents(ctx context.Context)
}

// EvaluationSlots says how many requests are inspected at once.
type EvaluationSlots struct {
	Running int64
	Most    int
	// QueueWait is how long a request waits for its turn.
	QueueWait time.Duration
}
