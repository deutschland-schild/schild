package waf

import "time"

// LimitsEvaluation is the factory of the module for a command that has no gateway to ask,
// with the settings of the config.
type LimitsEvaluation interface {
	// EvalTimeout is how long the rules may take for one request.
	EvalTimeout() time.Duration
}
