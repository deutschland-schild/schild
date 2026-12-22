package impl

import (
	"net/http"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// settings is the answer of getSettings and updateSettings.
type settings struct {
	Profile   string            `json:"profile"`
	Retention settingsRetention `json:"retention"`
}

type settingsRetention struct {
	RawIPDays     int `json:"raw_ip_days"`
	EventsDays    int `json:"events_days"`
	MaxSizeMB     int `json:"max_size_mb"`
	SummariesDays int `json:"summaries_days"`
}

func (s *DashboardService) settingsView() settings {
	c := s.config()
	return settings{Profile: c.Profile,
		Retention: settingsRetention{RawIPDays: c.Retention.RawIPDays, EventsDays: c.Retention.EventsDays, MaxSizeMB: c.Retention.MaxSizeMB, SummariesDays: c.Retention.SummariesDays}}
}

func (s *DashboardService) getSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.settingsView())
}

func (s *DashboardService) patchSettings(w http.ResponseWriter, r *http.Request) {
	var p modules.SettingsPatch
	if !decode(w, r, &p) {
		return
	}
	ctx := s.withAuditOrigin(r, "updateSettings")
	if _, err := s.Apply(ctx, p); err != nil {
		invalid(w, "Diese Einstellung ist nicht möglich: "+err.Error())
		return
	}
	writeJSON(w, 200, s.settingsView())
}
