package engine

import (
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/request_inspection"
)

// probeClient is the documentation address a sample comes from (RFC 5737).
const probeClient = "192.0.2.10"

// Probe runs a sample request through phases 1 and 2 of the running rules and
// returns what matched (FEAT-13). Nothing reaches a backend, a counter or a log:
// the caller only reads the answer. A sample over the body limits returns its
// LimitError, as a real request would get it.
func (inst *Instance) Probe(r *http.Request, budget time.Duration) (a *waf.Analysis, hits []waf.ProbeHit, err error) {
	tx, c := inst.NewTransaction()
	timer := time.AfterFunc(budget, func() { c.Cancel() })
	defer func() {
		timer.Stop()
		if v := recover(); v != nil {
			if !waf.IsCancelled(v) {
				panic(v)
			}
			a, hits, err = nil, nil, waf.ErrProbeTimeout
		}
		c.Finish()
		_ = tx.Close()
	}()
	request_inspection.ProcessHeaders(tx, r, probeClient, 40000)
	if _, _, err := request_inspection.ReadBody(tx, r, hard_limits.DefaultLimits); err != nil {
		return nil, nil, err
	}
	_, _ = tx.ProcessRequestBody()
	mrs := tx.MatchedRules()
	for _, mr := range mrs {
		id := mr.Rule().ID()
		for _, md := range mr.MatchedDatas() {
			if md == nil || md.Variable() == 0 {
				continue
			}
			hits = append(hits, waf.ProbeHit{ID: id, Variable: md.Variable().Name(), Key: md.Key()})
		}
	}
	return inst.Analyze(mrs), hits, nil
}
