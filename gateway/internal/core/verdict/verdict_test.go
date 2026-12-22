package verdict_test

import (
	"context"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/verdict"
)

type stubStage struct {
	id     string
	v      verdict.Verdict
	called *int
}

func (s stubStage) StageID() string { return s.id }
func (s stubStage) Inspect(_ context.Context, _ *verdict.Request) verdict.Verdict {
	if s.called != nil {
		*s.called++
	}
	return s.v
}

func TestChainAccumulatesScoresAndShortCircuitsOnTerminalAction(t *testing.T) {
	var thirdCalls int
	chain := verdict.NewChain(
		stubStage{id: "first", v: verdict.Verdict{Action: verdict.ActionScore, Score: 3, Reason: "minor"}},
		stubStage{id: "second", v: verdict.Verdict{Action: verdict.ActionBlock, Reason: "banned"}},
		stubStage{id: "third", v: verdict.Verdict{Action: verdict.ActionScore, Score: 10}, called: &thirdCalls},
	)

	res := chain.Evaluate(context.Background(), &verdict.Request{Path: "/login"})
	if res.Final.Action != verdict.ActionBlock || res.Final.Stage != "second" || res.Final.Reason != "banned" {
		t.Fatalf("unexpected final verdict: %+v", res.Final)
	}
	if res.TotalScore != 3 {
		t.Fatalf("total score: want 3, got %d", res.TotalScore)
	}
	if thirdCalls != 0 {
		t.Fatalf("third stage should not have run after block, called %d times", thirdCalls)
	}
}

func TestChainAccumulatesScoresWithoutTerminalAction(t *testing.T) {
	chain := verdict.NewChain(
		stubStage{id: "a", v: verdict.Pass()},
		stubStage{id: "b", v: verdict.Verdict{Action: verdict.ActionScore, Score: 4, Reason: "r1"}},
		stubStage{id: "c", v: verdict.Verdict{Action: verdict.ActionScore, Score: 7, Reason: "r2"}},
	)

	res := chain.Evaluate(context.Background(), &verdict.Request{})
	if res.TotalScore != 11 {
		t.Fatalf("total score: want 11, got %d", res.TotalScore)
	}
	if res.Final.Action != verdict.ActionScore || res.Final.Stage != "c" || res.Final.Reason != "r2" {
		t.Fatalf("unexpected final verdict: %+v", res.Final)
	}
	ids := chain.Stages()
	if len(ids) != 3 || ids[0] != "a" || ids[1] != "b" || ids[2] != "c" {
		t.Fatalf("unexpected stage ids: %v", ids)
	}
}
