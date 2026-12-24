//go:build !release

package impl

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// membership is a group this gateway is in, or was.
type membership struct {
	cluster.OtherGateways
	removed bool
}

func (m membership) Removed() bool { return m.removed }

// TestRulesOfGroupAreBuiltAgain: rules that did not build with what the group sent are built
// again when it is time, and only then. A gateway that is no member any more leaves its rules
// alone.
func TestRulesOfGroupAreBuiltAgain(t *testing.T) {
	builds, failure := 0, errors.New("the store is busy")
	r := newRulesOfGroup(func(context.Context) error { builds++; return failure }, slog.New(slog.DiscardHandler))
	round := func(removed bool) { r.GroupExchange().Round(t.Context(), membership{removed: removed}) }

	round(false)
	if builds != 0 {
		t.Fatalf("%d builds before the group sent anything", builds)
	}
	r.Build(t.Context())
	round(false)
	if builds != 1 || !r.RetryPending(false) {
		t.Fatalf("%d builds, pending %v; want one, and the next one later", builds, r.RetryPending(false))
	}
	r.RetryPending(true)
	round(true)
	if builds != 1 {
		t.Fatalf("a gateway that was removed built the rules of its group")
	}
	round(false)
	if builds != 2 || !r.RetryPending(false) {
		t.Fatalf("%d builds, pending %v; want the retry, which failed too", builds, r.RetryPending(false))
	}
	failure = nil
	r.RetryPending(true)
	round(false)
	round(false)
	if builds != 3 || r.RetryPending(false) {
		t.Fatalf("%d builds, pending %v; want one that went well and no more", builds, r.RetryPending(false))
	}
}
