package dashboard

import (
	"context"
	"net/http"
	"sort"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
)

// ---------------------------------------------------------------- settings

func thresholdsView(t config.Thresholds) ScenarioThresholds {
	return ScenarioThresholds{Count: t.Count, WindowS: t.WindowS, SlowCount: t.SlowCount, SlowWindowS: t.SlowWindowS, BaselineFactor: t.BaselineFactor}
}

func (s *Server) behaviourSettings(ctx context.Context) BehaviourSettings {
	b := s.Config().Behaviour
	e := s.Behaviour
	out := BehaviourSettings{Presets: append([]string{}, b.Presets...), LearningUntil: tsp(e.LearnUntil()),
		BlockCapS: events.MaxBlockDefaultS, BlockStepsS: append([]int{}, events.LadderDefault...),
		HostingBlockStepsS: append([]int{}, events.LadderHosting...), HostingBlockCapS: events.MaxBlockHostingS}
	active := e.ActiveBlocks()
	for _, id := range config.ScenarioIDs {
		hits, would := e.Counts24h(id)
		out.Scenarios = append(out.Scenarios, ScenarioSetting{ID: id, Mode: e.Mode(id), EffectiveMode: e.EffectiveMode(id), Recommended: config.ScenarioRecommended[id],
			Thresholds: thresholdsView(e.Thresholds(id)), Defaults: thresholdsView(behaviour.Defaults[id]), Hits24h: hits, WouldBlock24h: would, BlocksActive: active[id]})
	}
	if s.InstalledAt != nil {
		out.InstalledAt = tsp(s.InstalledAt(ctx))
	}
	return out
}

func (s *Server) getBehaviourSettings(w http.ResponseWriter, r *http.Request) {
	if !s.behaviourAvailable(w) {
		return
	}
	writeJSON(w, 200, s.behaviourSettings(r.Context()))
}

var behaviourModes = map[string]bool{config.BehaviourOff: true, config.BehaviourObserve: true, config.BehaviourBlock: true}

func (s *Server) updateBehaviourSettings(w http.ResponseWriter, r *http.Request) {
	if !s.behaviourAvailable(w) {
		return
	}
	var p BehaviourSettingsPatch
	if !decode(w, r, &p) {
		return
	}
	modes := map[string]string{}
	if p.Scenarios != nil {
		modes = p.Scenarios.asMap()
	}
	for id, m := range modes {
		if !behaviourModes[m] {
			invalid(w, "Unbekannter Modus.", FieldError{Pointer: "/scenarios/" + id, Detail: "off, observe oder block"})
			return
		}
	}
	var thresholds map[string]config.Thresholds
	if p.Thresholds != nil {
		var errs []FieldError
		if thresholds, errs = p.Thresholds.asMap(); len(errs) > 0 {
			invalid(w, "Diese Schwelle ist nicht möglich.", errs...)
			return
		}
	}
	if len(p.PresetLimitModes) > 0 {
		preset := map[string]bool{}
		for _, l := range s.Behaviour.Limits() {
			preset[l.ID] = l.Source == "preset"
		}
		var errs []FieldError
		for id, m := range p.PresetLimitModes {
			switch {
			case !preset[id]:
				errs = append(errs, FieldError{Pointer: "/preset_limit_modes/" + id, Detail: "kein voreingestelltes Limit"})
			case !behaviourModes[m]:
				errs = append(errs, FieldError{Pointer: "/preset_limit_modes/" + id, Detail: "off, observe oder block"})
			}
		}
		if len(errs) > 0 {
			sort.Slice(errs, func(i, j int) bool { return errs[i].Pointer < errs[j].Pointer })
			invalid(w, "Dieses Limit lässt sich so nicht schalten.", errs...)
			return
		}
	}
	if s.ApplyBehaviour == nil {
		problem(w, http.StatusServiceUnavailable, "unavailable", "Diese Einstellung lässt sich hier nicht ändern.", nil)
		return
	}
	if _, err := s.ApplyBehaviour(r.Context(), modes, thresholds, p.PresetLimitModes); err != nil {
		invalid(w, "Diese Einstellung ist nicht möglich: "+err.Error())
		return
	}
	writeJSON(w, 200, s.behaviourSettings(r.Context()))
}
