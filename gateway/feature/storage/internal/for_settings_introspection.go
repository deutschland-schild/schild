package internal

import (
	"slices"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/settings_introspection"
	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
)

// SettingsIntrospection has how long data is kept. The size of schild.db nobody can change in the
// dashboard.
func (s *StorageService) SettingsIntrospection() settings_introspection.SettingsIntrospection {
	now, changes, fixed := s.Retention(), s.changedRetention.Changes(), s.FixedRetention()
	one := func(name string, days int, change *int) settings_introspection.IntrospectedSetting {
		return settings_introspection.IntrospectedSetting{Path: "storage." + name,
			Value:   duration_settings.Text(time.Duration(days) * duration_settings.Day),
			Changed: change != nil && !slices.Contains(fixed, name+"_days")}
	}
	return settings_introspection.SettingsIntrospection{Settings: []settings_introspection.IntrospectedSetting{
		one("keep_raw_ips", now.RawIPDays, changes.RawIPDays),
		one("keep_events", now.EventsDays, changes.EventsDays),
		one("keep_summaries", now.SummariesDays, changes.SummariesDays),
	}}
}
