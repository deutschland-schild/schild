// Package verdict defines the hot-path inspection interfaces shared between
// the gateway request pipeline and individual protection features.
//
// It intentionally has no dependencies on any other gateway/internal package
// so features and the request pipeline can stay decoupled without import cycles.
package verdict

import (
	"context"
	"net/netip"
	"time"
)

// Action is the outcome reported by a single inspection stage.
type Action uint8

const (
	// ActionPass means the stage found nothing remarkable.
	ActionPass Action = iota
	// ActionScore adds risk points to be evaluated centrally by decide.
	ActionScore
	// ActionChallenge requests a client challenge (e.g. browser check or waiting room).
	ActionChallenge
	// ActionBlock requests an immediate block (subject to observe mode where applicable).
	ActionBlock
	// ActionAllow explicitly exempts the request from downstream inspection.
	ActionAllow
)

func (a Action) String() string {
	switch a {
	case ActionPass:
		return "pass"
	case ActionScore:
		return "score"
	case ActionChallenge:
		return "challenge"
	case ActionBlock:
		return "block"
	case ActionAllow:
		return "allow"
	default:
		return "unknown"
	}
}

// Verdict is the structured result of one Stage.Inspect call.
type Verdict struct {
	Action Action
	Score  int
	Stage  string
	Reason string
	RuleID string
}

// Pass returns a zero-cost pass verdict.
func Pass() Verdict { return Verdict{Action: ActionPass} }

// Request carries read-only per-request metadata along the verdict chain.
// Callers allocate it once per HTTP request (typically on the stack) to avoid
// extra heap allocations on the hot path.
type Request struct {
	Site      string
	Method    string
	Host      string
	Path      string
	UserAgent string
	ClientIP  netip.Addr
	NetClass  string
	Now       time.Time
}

// ResponseInfo carries post-upstream metadata for Observer implementations.
type ResponseInfo struct {
	Status   int
	Bytes    int64
	Duration time.Duration
}

// Stage runs synchronously on the hot path before the upstream backend.
// Implementations must not perform blocking storage or network I/O.
type Stage interface {
	StageID() string
	Inspect(ctx context.Context, req *Request) Verdict
}

// Observer is optionally implemented by features that inspect the response
// after the upstream backend answers (for example behaviour rate tracking or
// latency monitoring).
type Observer interface {
	AfterResponse(req *Request, resp ResponseInfo)
}

// Chain evaluates an ordered slice of stages against a request.
// It stops early on ActionAllow, ActionBlock, or ActionChallenge and accumulates
// ActionScore verdicts.
type Chain struct {
	stages []Stage
}

// NewChain returns an immutable stage chain.
func NewChain(stages ...Stage) *Chain {
	cp := make([]Stage, 0, len(stages))
	for _, s := range stages {
		if s != nil {
			cp = append(cp, s)
		}
	}
	return &Chain{stages: cp}
}

// Stages returns the ordered stage IDs in the chain.
func (c *Chain) Stages() []string {
	if c == nil {
		return nil
	}
	ids := make([]string, len(c.stages))
	for i, s := range c.stages {
		ids[i] = s.StageID()
	}
	return ids
}

// Result is the aggregated outcome of running a Chain.
type Result struct {
	Final      Verdict
	TotalScore int
}

// Evaluate runs the chain in order and returns the combined Result.
func (c *Chain) Evaluate(ctx context.Context, req *Request) Result {
	if c == nil {
		return Result{Final: Pass()}
	}
	var res Result
	for _, s := range c.stages {
		v := s.Inspect(ctx, req)
		if v.Stage == "" {
			v.Stage = s.StageID()
		}
		switch v.Action {
		case ActionPass:
			continue
		case ActionScore:
			res.TotalScore += v.Score
			if res.Final.Action == ActionPass || v.Score > res.Final.Score {
				res.Final = v
			}
		case ActionAllow, ActionBlock, ActionChallenge:
			res.Final = v
			return res
		}
	}
	return res
}
