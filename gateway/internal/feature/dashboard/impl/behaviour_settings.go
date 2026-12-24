package impl

import (
	"context"
	"errors"
	"net/http"
	"sort"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

func thresholdsView(t config.Thresholds) scenarioThresholds {
	return scenarioThresholds{Count: t.Count, WindowS: t.WindowS, SlowCount: t.SlowCount, SlowWindowS: t.SlowWindowS, BaselineFactor: t.BaselineFactor}
}

func (s *DashboardService) behaviourSettings(ctx context.Context) behaviourSettings {
	in, fixed := s.rules.Rules(), s.rules.Settings().Fixed
	out := behaviourSettings{Presets: append([]string{}, s.rules.Settings().Presets...), LearningUntil: timeTextOrNil(in.LearningUntil),
		BlockCapS: events.MaxBlockDefaultS, BlockStepsS: append([]int{}, events.LadderDefault...),
		HostingBlockStepsS: append([]int{}, events.LadderHosting...), HostingBlockCapS: events.MaxBlockHostingS}
	for _, x := range in.Scenarios {
		out.Scenarios = append(out.Scenarios, scenarioSetting{ID: x.ID, Fixed: append([]string{}, fixed[x.ID]...), Mode: x.Mode, EffectiveMode: x.EffectiveMode, Recommended: config.ScenarioRecommended[x.ID],
			Thresholds: thresholdsView(x.Thresholds), Defaults: thresholdsView(x.Defaults), Hits24h: x.Hits, WouldBlock24h: x.WouldBlock, BlocksActive: x.BlocksRunning})
	}
	out.InstalledAt = timeTextOrNil(s.store.InstalledAt(ctx))
	return out
}

func (s *DashboardService) getBehaviourSettings(w http.ResponseWriter, r *http.Request) {
	if !s.behaviourAvailable(w) {
		return
	}
	writeJSON(w, 200, s.behaviourSettings(r.Context()))
}

var behaviourModes = map[string]bool{config.BehaviourOff: true, config.BehaviourObserve: true, config.BehaviourBlock: true}

func (s *DashboardService) updateBehaviourSettings(w http.ResponseWriter, r *http.Request) {
	if !s.behaviourAvailable(w) {
		return
	}
	var p behaviourSettingsPatch
	if !decode(w, r, &p) {
		return
	}
	modes := map[string]string{}
	if p.Scenarios != nil {
		modes = p.Scenarios.asMap()
	}
	for id, m := range modes {
		if !behaviourModes[m] {
			invalid(w, "Unbekannter Modus.", dashboard.FieldError{Pointer: "/scenarios/" + id, Detail: "off, observe oder block"})
			return
		}
	}
	var thresholds map[string]config.Thresholds
	if p.Thresholds != nil {
		var errs []dashboard.FieldError
		if thresholds, errs = p.Thresholds.asMap(); len(errs) > 0 {
			invalid(w, "Diese Schwelle ist nicht möglich.", errs...)
			return
		}
	}
	if len(p.PresetLimitModes) > 0 {
		preset := map[string]bool{}
		for _, l := range s.limitsInForce() {
			preset[l.ID] = l.Source == "preset"
		}
		var errs []dashboard.FieldError
		for id, m := range p.PresetLimitModes {
			switch {
			case !preset[id]:
				errs = append(errs, dashboard.FieldError{Pointer: "/preset_limit_modes/" + id, Detail: "kein voreingestelltes Limit"})
			case !behaviourModes[m]:
				errs = append(errs, dashboard.FieldError{Pointer: "/preset_limit_modes/" + id, Detail: "off, observe oder block"})
			}
		}
		if len(errs) > 0 {
			sort.Slice(errs, func(i, j int) bool { return errs[i].Pointer < errs[j].Pointer })
			invalid(w, "Dieses Limit lässt sich so nicht schalten.", errs...)
			return
		}
	}
	err := s.rules.ChangeScenarios(r.Context(), modes, thresholds, p.PresetLimitModes)
	if errors.Is(err, behaviour.ErrSetInConfig) {
		problem(w, http.StatusConflict, "config_limit", "Dieser Wert steht im Caddyfile (Modul behaviour) und lässt sich nur dort ändern.", nil)
		return
	}
	if err != nil {
		invalid(w, "Diese Einstellung ist nicht möglich: "+err.Error())
		return
	}
	writeJSON(w, 200, s.behaviourSettings(r.Context()))
}
