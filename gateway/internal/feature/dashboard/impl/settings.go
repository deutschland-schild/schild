package impl

import (
	"net/http"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Settings are the editable settings.
type Settings struct {
	Profile   string            `json:"profile"`
	Retention SettingsRetention `json:"retention"`
}

// SettingsRetention is retention.
type SettingsRetention struct {
	RawIPDays     int `json:"raw_ip_days"`
	EventsDays    int `json:"events_days"`
	MaxSizeMB     int `json:"max_size_mb"`
	SummariesDays int `json:"summaries_days"`
}

func (s *DashboardService) settingsView() Settings {
	c := s.Config()
	return Settings{Profile: c.Profile,
		Retention: SettingsRetention{RawIPDays: c.Retention.RawIPDays, EventsDays: c.Retention.EventsDays, MaxSizeMB: c.Retention.MaxSizeMB, SummariesDays: c.Retention.SummariesDays}}
}

func (s *DashboardService) getSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.settingsView())
}

func (s *DashboardService) patchSettings(w http.ResponseWriter, r *http.Request) {
	var p modules.SettingsPatch
	if !decode(w, r, &p) {
		return
	}
	ctx := s.origin(r, "updateSettings")
	if _, err := s.Apply(ctx, p); err != nil {
		invalid(w, "Diese Einstellung ist nicht möglich: "+err.Error())
		return
	}
	writeJSON(w, 200, s.settingsView())
}
