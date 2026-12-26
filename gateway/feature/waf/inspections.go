package waf

import "time"

// Inspections says how the inspections of the requests go. Find it with NoInspections for a
// build without the module.
type Inspections interface {
	// EvaluationSlots are the limits of the inspections that run at once.
	EvaluationSlots() EvaluationSlots
	// InspectionTime is how long the rules took at most for this share of the requests of
	// the last hour (0.95), in milliseconds. known is false when there was none.
	InspectionTime(share float64, now time.Time) (milliseconds float64, known bool)
}

// EvaluationSlots says how many requests are inspected at once.
type EvaluationSlots struct {
	Running int64
	Most    int
	// QueueWait is how long a request waits for its turn.
	QueueWait time.Duration
	// Timeout is how long one inspection may take.
	Timeout time.Duration
}

// NoInspections has no slots and no times, because nothing is inspected.
var NoInspections Inspections = noInspections{}

type noInspections struct{}

func (noInspections) EvaluationSlots() EvaluationSlots { return EvaluationSlots{} }

func (noInspections) InspectionTime(float64, time.Time) (milliseconds float64, known bool) {
	return 0, false
}

var _ Inspections = noInspections{}
