package internal

import (
	"bytes"
	"log/slog"
	"sync/atomic"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// rulesInCluster says in a build without schild.waf whether its cluster switched rules on. An
// attacker would get past them here, so this gateway then answers 503.
type rulesInCluster struct {
	values cluster.ValuesInCluster
	log    *slog.Logger
	last   atomic.Pointer[rulesOfValue]
}

// rulesOfValue is what one stored value switches on.
type rulesOfValue struct {
	value []byte
	on    []rules.Repository
}

// Off is asked with every request. A value that cannot be read counts as on.
func (r *rulesInCluster) Off() bool {
	value, err := r.values.ValueInCluster(waf.RuntimeConfigKey)
	if err != nil {
		ratelog.Warn(r.log, "this build has no module waf, and whether the cluster has rules switched on is not known: requests are answered with 503", "err", err)
		return false
	}
	last := r.last.Load()
	if last == nil || !bytes.Equal(last.value, value) {
		next := &rulesOfValue{value: value, on: waf.SwitchedOn(value)}
		if r.last.CompareAndSwap(last, next) {
			r.logChange(last, next)
		}
		last = next
	}
	return len(last.on) == 0
}

func (r *rulesInCluster) logChange(before, now *rulesOfValue) {
	switch wasOn := before != nil && len(before.on) > 0; {
	case len(now.on) > 0 && !wasOn:
		r.log.Error("the cluster has rules switched on, and this build has no module waf: every request is answered with 503. Install the build of the other gateways here", "rules", now.on)
	case len(now.on) == 0 && wasOn:
		r.log.Info("the cluster has no rules switched on any more: requests pass again")
	}
}
