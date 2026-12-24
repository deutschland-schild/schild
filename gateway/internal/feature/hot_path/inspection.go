package hot_path

import (
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// InspectStage checks a request and its body with rules. The hot path decides what follows
// from it: a request that could not be inspected never reaches the website.
type InspectStage interface {
	// Ready: there are rules. A request that comes before is refused, and nobody reads its
	// body.
	Ready() bool
	// Inspect reads r.Body, which the hot path has put its guard around, within the limits
	// of the request. It reads on the goroutine of the caller, and closes r.Body as soon as
	// it needs no more of it: the next body gets its place then, not after the rules.
	//
	// It returns a *BodyReadError or an *EvaluationError when it could not inspect the
	// request. The Inspection is never nil, also with an error, and the hot path always
	// closes it.
	Inspect(r *http.Request, request InspectRequest) (Inspection, error)
}

// InspectRequest is what the hot path tells the inspection.
type InspectRequest struct {
	Facts RequestFacts
	// Limits are what the body may not be over, in size and in shape.
	Limits hard_limits.Limits
	// BodyGone is called once, when the memory and the temporary files of the body are
	// free again. After EvaluationTookTooLong that can be later than Close, and from
	// another goroutine.
	BodyGone func()
}

// Inspection is what the rules found, and the body they read.
type Inspection interface {
	Findings() InspectionFindings
	// Parameters are the names in the query and the body, never their values. It reads the
	// body for them, so ask only when somebody needs them.
	Parameters() []string
	// Body returns the body from its start, nil for a request without one. It is gone after
	// Close.
	Body() (io.Reader, error)
	BodyBytes() int64
	// Duration is how long the rules took, with the wait for a free slot and without the time
	// in which the body came in.
	Duration() time.Duration
	Close() error
}

// InspectionFindings are the rules that matched. It is empty when none did.
type InspectionFindings struct {
	// Rules has every rule that matched, but those that are off for the website.
	Rules []events.MatchedRule
	// RuleKeys are their ids as lists and counters have them, in the same order.
	RuleKeys []string
	// TopRules are up to three of RuleKeys, the most severe first.
	TopRules [3]string
	// Score is the sum of the anomaly points as 0 to 100: from 40 on the rules would block.
	Score int
	// TopMessage is the message of the rule with the most points.
	TopMessage string

	// Hits are what the rules do for this website and this client. The hot path makes the
	// decision of them (decide.Decide).
	Hits []decide.Hit
	// BlockingRules are those of RuleKeys that a block goes back to.
	BlockingRules []string
	// CountedRules are the rules that the module schild.behaviour counts for a client who hits rules
	// again and again.
	CountedRules []int
}

// BodyReadError: the body did not come in, or it is over a limit. Err says which.
type BodyReadError struct{ Err error }

func (e *BodyReadError) Error() string { return "read the body: " + e.Err.Error() }

func (e *BodyReadError) Unwrap() error { return e.Err }

// EvaluationError: the rules did not come to a result.
type EvaluationError struct{ Failure EvaluationFailure }

func (e *EvaluationError) Error() string { return "inspect the request: " + e.Failure.String() }

type EvaluationFailure uint8

const (
	// EvaluationHasNoRules: nobody can inspect a request yet, or no module does.
	EvaluationHasNoRules EvaluationFailure = iota
	// EvaluationFoundNoSlot: too many requests are inspected already.
	EvaluationFoundNoSlot
	EvaluationTookTooLong
	// EvaluationBroke: a panic in the rules.
	EvaluationBroke
	// EvaluationOfBrokenBody: the rules could not parse the body. Findings has what they
	// found nevertheless, as with EvaluationOfTooManyArguments.
	EvaluationOfBrokenBody
	// EvaluationOfTooManyArguments: the rules did not see all of them.
	EvaluationOfTooManyArguments
)

func (f EvaluationFailure) String() string {
	switch f {
	case EvaluationHasNoRules:
		return "there are no rules"
	case EvaluationFoundNoSlot:
		return "no free slot"
	case EvaluationTookTooLong:
		return "it took too long"
	case EvaluationBroke:
		return "the rules failed"
	case EvaluationOfBrokenBody:
		return "the body cannot be parsed"
	case EvaluationOfTooManyArguments:
		return "too many arguments"
	}
	return "unknown failure"
}

// ProvidesInspectStage is a module that inspects requests.
type ProvidesInspectStage interface {
	InspectStage() InspectStage
}

// NoInspectStage inspects nothing and says so with an error, so that a wiring error lets
// nothing pass. Without rules only the operator can let requests pass, by switching every
// rule repository off. The hot path then holds the body itself.
var NoInspectStage ProvidesInspectStage = noInspectStage{}

type noInspectStage struct{}

func (s noInspectStage) InspectStage() InspectStage { return s }

func (noInspectStage) Ready() bool { return false }

func (noInspectStage) Inspect(_ *http.Request, request InspectRequest) (Inspection, error) {
	return &notInspected{bodyGone: request.BodyGone}, &EvaluationError{Failure: EvaluationHasNoRules}
}

type notInspected struct{ bodyGone func() }

func (*notInspected) Findings() InspectionFindings { return InspectionFindings{} }

func (*notInspected) Parameters() []string { return nil }

func (*notInspected) Body() (io.Reader, error) { return nil, errBodyNotRead }

func (*notInspected) BodyBytes() int64 { return 0 }

func (*notInspected) Duration() time.Duration { return 0 }

func (i *notInspected) Close() error {
	if i.bodyGone != nil {
		i.bodyGone()
		i.bodyGone = nil
	}
	return nil
}

var errBodyNotRead = errors.New("nobody has read the body")

var (
	_ InspectStage = noInspectStage{}
	_ Inspection   = (*notInspected)(nil)
	_ error        = (*BodyReadError)(nil)
	_ error        = (*EvaluationError)(nil)
)
