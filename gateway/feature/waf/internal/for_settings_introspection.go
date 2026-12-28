package internal

import (
	"strconv"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/feature/settings_introspection"
)

// SettingsIntrospection has the modes and thresholds. The single rules people switched off are no
// settings of the Caddyfile and not in it.
func (s *WAFService) SettingsIntrospection() settings_introspection.SettingsIntrospection {
	now, changes := s.SettingsWithChanges()
	var all settings_introspection.SettingsIntrospection
	add := func(path, value string, changed bool) {
		all.Settings = append(all.Settings, settings_introspection.IntrospectedSetting{Path: "waf." + path, Value: value, Changed: changed})
	}
	for _, repository := range []rules.Repository{rules.RepoCRS, rules.RepoCrowdsec, rules.RepoLocal} {
		add(repository.String()+".mode", now.EnforcementMode(repository).String(),
			s.settings.EnforcementMode(repository).IsZero() && !changes.EnforcementMode(repository).IsZero())
	}
	inConfig, changed := s.settings.CRS, changes.CRS
	add("crs.paranoia_level", strconv.Itoa(now.CRS.ParanoiaLevel), inConfig.ParanoiaLevel == 0 && changed.ParanoiaLevel != nil)
	add("crs.inbound_anomaly_threshold", strconv.Itoa(now.CRS.InboundAnomalyThreshold),
		inConfig.InboundAnomalyThreshold == 0 && changed.InboundAnomalyThreshold != nil)
	return all
}
