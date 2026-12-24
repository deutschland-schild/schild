package impl

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

const (
	// rulesRetryAfter is when rules that did not build with what the group sent are built
	// again.
	rulesRetryAfter = 15 * time.Second
	// rulesRetryLook is how often a gateway looks whether it is time.
	rulesRetryLook = time.Second
)

// RulesOfGroup builds the rules with what other gateways of the group changed.
//
// The group hands a change over once: when the store has it, the next rounds see nothing
// new. So a build that failed is tried again here, always from what is stored by then.
type RulesOfGroup struct {
	// dependencies
	build func(ctx context.Context) error
	log   *slog.Logger

	// state
	lock    sync.Mutex // around a build
	retryAt time.Time  // zero: the last build went well
}

func newRulesOfGroup(build func(ctx context.Context) error, log *slog.Logger) *RulesOfGroup {
	return &RulesOfGroup{build: build, log: log}
}

// Build is called after a change of the group is stored.
func (r *RulesOfGroup) Build(ctx context.Context) {
	r.lock.Lock()
	defer r.lock.Unlock()
	r.buildLocked(ctx)
}

func (r *RulesOfGroup) buildLocked(ctx context.Context) {
	if err := r.build(ctx); err != nil {
		r.retryAt = time.Now().Add(rulesRetryAfter)
		ratelog.Error(r.log, "cluster: rule activation failed, retry scheduled", "err", err)
		return
	}
	r.retryAt = time.Time{}
}

// GroupExchange has the retry run while this gateway is a member of a group. It says nothing
// to the others.
func (r *RulesOfGroup) GroupExchange() cluster.GroupExchange {
	return cluster.GroupExchange{Name: "cluster-rules", Every: rulesRetryLook, Round: r.retry}
}

func (r *RulesOfGroup) retry(ctx context.Context, others cluster.OtherGateways) {
	if others.Removed() {
		return
	}
	r.lock.Lock()
	defer r.lock.Unlock()
	if !r.retryAt.IsZero() && !time.Now().Before(r.retryAt) {
		r.buildLocked(ctx)
	}
}
