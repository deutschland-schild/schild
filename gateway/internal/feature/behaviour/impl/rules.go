package impl

import (
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
)

func (m *BehaviourService) Rules() modules.RulesInForce {
	e := m.Engine
	out := modules.RulesInForce{LearningUntil: e.LearnUntil()}
	running := e.ActiveBlocks()
	for _, id := range config.ScenarioIDs {
		s := modules.ScenarioInForce{ID: id, Mode: e.Mode(id), EffectiveMode: e.EffectiveMode(id),
			Thresholds: e.Thresholds(id), Defaults: behaviour_engine.Defaults[id], BlocksRunning: running[id]}
		s.Hits, s.WouldBlock = e.Counts24h(id)
		out.Scenarios = append(out.Scenarios, s)
	}
	for _, l := range e.Limits() {
		x := modules.LimitInForce{RateLimit: l.RateLimit, Source: l.Source, Preset: l.Preset, Recommended: l.Recommended, Matched: e.LimitMatched24h(l.RateLimit.ID)}
		x.Exceeded, x.Clients = e.LimitCounts24h(l.RateLimit.ID)
		out.Limits = append(out.Limits, x)
	}
	for _, id := range config.DetectorIDs {
		d := modules.DetectorInForce{ID: id, Thresholds: e.DistributedThresholds(id), Defaults: behaviour_engine.DistributedDefaults[id], Waves: e.Waves24h(id)}
		d.Mode, d.EffectiveMode = e.DistributedMode(id)
		out.Detectors = append(out.Detectors, d)
	}
	return out
}

func (m *BehaviourService) ReleasedSince(client netip.Addr, t time.Time) bool {
	return m.Engine.ReleasedSince(client, t)
}

func (m *BehaviourService) Wave(id string) (modules.Wave, bool) { return m.Engine.WaveByID(id) }

func (m *BehaviourService) EndWave(id string) (w modules.Wave, known, active bool) {
	return m.Engine.EndWave(id)
}

func (m *BehaviourService) TryLimit(l config.RateLimit) (modules.LimitTrial, error) {
	c, err := behaviour_engine.CompileLimit(l)
	if err != nil {
		return nil, err
	}
	return c.DryRun, nil
}
