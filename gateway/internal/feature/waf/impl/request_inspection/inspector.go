package request_inspection

import (
	"io"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/corazawaf/coraza/v3/types"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// Inspector runs a request through the rules, on a bounded number of slots and within a
// time limit.
//
// It outlives a reload: an evaluation that ran out of its time keeps its slot until it has
// stopped, whatever config runs by then.
type Inspector struct {
	// dependencies
	rules rulesInForce

	// state
	timeout atomic.Int64 // waf.eval_timeout_ms, a time.Duration
	evals   atomic.Pointer[evalPool]
	// TestHook runs inside the timed phases (tests only).
	TestHook func(phase string)
}

// rulesInForce are asked for every request.
type rulesInForce interface {
	// Instance and Effect.
	waf.WAF
	// Released: the operator released this client from the rules of source ("crs", "local",
	// "crowdsec:<base id>") for a time.
	Released(client netip.Addr, source decisions.Source, now time.Time) bool
}

const defaultTimeout = time.Second

func NewInspector(rules rulesInForce) *Inspector {
	s := &Inspector{rules: rules}
	s.SetTimeout(0)
	s.SetEvalLimits(EvalLimits{})
	return s
}

// SetTimeout sets how long the rules may take for one request, 0 for the default. A body
// that they read as text gets more (bodyBudget).
func (s *Inspector) SetTimeout(timeout time.Duration) {
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	s.timeout.Store(int64(timeout))
}

// Timeout is what SetTimeout set.
func (s *Inspector) Timeout() time.Duration { return time.Duration(s.timeout.Load()) }

func (s *Inspector) Ready() bool { return s.rules.Instance() != nil }

func (s *Inspector) Inspect(r *http.Request, request hot_path.InspectRequest) (hot_path.Inspection, error) {
	i := &inspection{request: request, r: r}
	rules := s.rules.Instance() // once: a swap of the rules acts from the next request on
	if rules == nil {
		return i, failed(hot_path.EvaluationHasNoRules)
	}
	var cancel waf.Cancel
	i.tx, cancel = rules.NewTransaction()
	returned := false
	defer func() {
		if !returned { // a panic: nobody else has the transaction
			_ = i.Close()
		}
	}()
	err := s.run(i, rules, cancel)
	returned = true
	return i, err
}

func failed(failure hot_path.EvaluationFailure) error {
	return &hot_path.EvaluationError{Failure: failure}
}

// run takes the request through both phases of the rules, with the body read in between, and
// evaluates what matched.
func (s *Inspector) run(i *inspection, rules waf.Instance, cancel waf.Cancel) error {
	facts, timeout := i.request.Facts, time.Duration(s.timeout.Load())
	client := ""
	if facts.Client.IsValid() {
		client = facts.Client.String()
	}
	limits, shape := s.EvalLimits(), shapeOf(i.r)
	if err := s.runPhase(i, costOf(limits, shape, facts), timeout, cancel, func() {
		s.testHook("headers")
		ProcessHeaders(i.tx, i.r, client, facts.ClientPort)
	}); err != nil {
		return err
	}
	// The body is read outside the time limit and without a slot. An over-limit body is
	// rejected while it streams in, before phase 2 ever runs. How long the read lasts is
	// bounded by the server. Coraza keeps up to 128 KiB in memory and spills the rest to a
	// temporary file.
	if err := i.readBody(&shape); err != nil {
		return err
	}
	var matched []types.MatchedRule
	// Phase 2 gets what is left of the time after phase 1, plus the allowance for a text
	// body; expensive requests take a heavy slot.
	if err := s.runPhase(i, costOf(limits, shape, facts), bodyBudget(limits, timeout, shape)-i.duration, cancel, func() {
		s.testHook("body")
		_, _ = i.tx.ProcessRequestBody()
		matched = i.tx.MatchedRules()
		s.testHook("body-done")
	}); err != nil {
		return err
	}
	analysis := rules.Analyze(matched)
	i.found = findingsOf(analysis, s.applyRules(analysis, facts), i.r)
	if analysis.BodyError {
		return failed(hot_path.EvaluationOfBrokenBody)
	}
	if analysis.ArgsLimit {
		// Coraza >= 3.8 drops arguments beyond SecArgumentsLimit, so the
		// tail of the request was never inspected (M1, K3).
		return failed(hot_path.EvaluationOfTooManyArguments)
	}
	return nil
}

// runPhase runs one phase of the rules on a slot. After a timeout the transaction belongs to
// the goroutine that waits for the phase to stop.
func (s *Inspector) runPhase(i *inspection, cost Cost, budget time.Duration, cancel waf.Cancel, phase func()) error {
	start := time.Now()
	result := s.runEval(cost, budget, cancel, phase, func() { _ = i.end() })
	i.duration += time.Since(start)
	switch result {
	case evalDone:
		return nil
	case evalBusy:
		return failed(hot_path.EvaluationFoundNoSlot)
	case evalTimedOut:
		i.closed = true
		return failed(hot_path.EvaluationTookTooLong)
	}
	return failed(hot_path.EvaluationBroke)
}

func (s *Inspector) testHook(phase string) {
	if s.TestHook != nil {
		s.TestHook(phase)
	}
}

// inspection is one request in the rules. It belongs to the goroutine of the request, but
// for a transaction that ran out of its time.
type inspection struct {
	request hot_path.InspectRequest
	r       *http.Request
	tx      types.Transaction // nil: there were no rules

	hasBody   bool // the transaction has it
	bodyBytes int64
	found     hot_path.InspectionFindings
	duration  time.Duration
	closed    bool // or somebody else will close it
}

// readBody buffers the body in the transaction and adds it to the shape of the request.
func (i *inspection) readBody(shape *Shape) error {
	if !hard_limits.HasBody(i.r) {
		return nil
	}
	_, info, err := ReadBodyInfo(i.tx, i.r, i.request.Limits)
	_ = i.r.Body.Close() // the hot path has room for the next body
	i.bodyBytes = info.Bytes
	if err != nil {
		return &hot_path.BodyReadError{Err: err}
	}
	shape.Body, i.hasBody = info, true
	return nil
}

func (i *inspection) Findings() hot_path.InspectionFindings { return i.found }

func (i *inspection) Parameters() []string { return parameterNames(i.r, i.Body) }

func (i *inspection) Body() (io.Reader, error) {
	if !i.hasBody {
		return nil, nil
	}
	return i.tx.RequestBodyReader()
}

func (i *inspection) BodyBytes() int64 { return i.bodyBytes }

func (i *inspection) Duration() time.Duration { return i.duration }

func (i *inspection) Close() error {
	if i.closed {
		return nil
	}
	i.closed = true
	return i.end()
}

// end closes the transaction. That removes the temporary files of the body, so its bytes are
// free from here on.
func (i *inspection) end() (err error) {
	if i.tx != nil {
		err = i.tx.Close()
	}
	if i.request.BodyGone != nil {
		i.request.BodyGone()
	}
	return err
}

var (
	_ waf.CalledFromHotPath = (*Inspector)(nil)
	_ hot_path.Inspection   = (*inspection)(nil)
)
