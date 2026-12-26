package waf

import (
	"errors"
	"net/http"
	"time"

	"github.com/corazawaf/coraza/v3/types"
)

// Instance is a set of compiled rules that inspects requests. It never
// changes: other rules are another instance, and a request keeps the one it
// began with.
type Instance interface {
	// NewTransaction starts a transaction whose evaluation can be cancelled.
	NewTransaction() (types.Transaction, Cancel)
	// Analyze classifies the matched rules of a finished transaction.
	Analyze(mrs []types.MatchedRule) *Analysis
	// Probe runs a sample request through the rules and returns what matched
	// (FEAT-13). Nothing reaches a backend, a counter or a log.
	Probe(r *http.Request, budget time.Duration) (*Analysis, []ProbeHit, error)
}

// Cancel stops the evaluation of one transaction.
type Cancel interface {
	// Cancel requests the stop. It reports whether the evaluation was still
	// running (false after Finish).
	Cancel() bool
	// Finish disarms the checkpoints. Call it once the goroutine that evaluated
	// the transaction has stopped and before Close (Coraza logs from Close).
	Finish()
}

// ProbeHit is one place a rule matched in a sample request.
type ProbeHit struct {
	ID       int
	Variable string // e.g. ARGS_POST, REQUEST_FILENAME
	Key      string // e.g. json.components.0.updates.text, "" for a whole variable
}

// ErrCancelled is the panic value that stops a cancelled evaluation. Callers
// of Instance.NewTransaction run the phases with a recover (the gate does)
// and treat the transaction as uninspected.
var ErrCancelled = errors.New("waf: evaluation cancelled")

// ErrProbeTimeout: the sample took longer than its budget.
var ErrProbeTimeout = errors.New("waf: sample evaluation timed out")

// IsCancelled reports whether a recovered panic value is the cancellation.
func IsCancelled(v any) bool {
	err, ok := v.(error)
	return ok && errors.Is(err, ErrCancelled)
}
