package waf

import "time"

// Inspections says how the inspections of the requests go. Find it with NoInspections for a
// build without the module.
type Inspections interface {
	// EvaluationSlots are the limits of the inspections that run at once.
	EvaluationSlots() EvaluationSlots
}

// EvaluationSlots says how many requests are inspected at once.
type EvaluationSlots struct {
	Running int64
	Most    int
	// QueueWait is how long a request waits for its turn.
	QueueWait time.Duration
}

// NoInspections has no slots, because nothing is inspected.
var NoInspections Inspections = noInspections{}

type noInspections struct{}

func (noInspections) EvaluationSlots() EvaluationSlots { return EvaluationSlots{} }
