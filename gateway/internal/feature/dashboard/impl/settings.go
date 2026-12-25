package impl

import (
	"errors"
	"net/http"

	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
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
	// Fixed are the names of the values the config sets.
	Fixed []string `json:"fixed"`
}

// settingsChange is the body of updateSettings.
type settingsChange struct {
	Retention *retention.RetentionRuntimeConfig `json:"retention,omitempty"`
}

func (s *DashboardService) settingsView() settings {
	keep := s.storage.Retention()
	return settings{Profile: s.core.Settings.Profile,
		Retention: settingsRetention{RawIPDays: keep.RawIPDays, EventsDays: keep.EventsDays, MaxSizeMB: keep.MaxSizeMB, SummariesDays: keep.SummariesDays, Fixed: s.storage.FixedRetention()}}
}

func (s *DashboardService) getSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.settingsView())
}

func (s *DashboardService) patchSettings(w http.ResponseWriter, r *http.Request) {
	var change settingsChange
	if !decode(w, r, &change) {
		return
	}
	if change.Retention != nil {
		err := s.storage.ChangeRetention(s.withAuditOrigin(r, "updateSettings"), *change.Retention)
		if errors.Is(err, retention.ErrSetInConfig) {
			problem(w, http.StatusConflict, "config_limit", "Dieser Wert steht im Caddyfile (Modul storage) und lässt sich nur dort ändern.", nil)
			return
		}
		if err != nil {
			invalid(w, "Diese Einstellung ist nicht möglich: "+err.Error())
			return
		}
	}
	writeJSON(w, 200, s.settingsView())
}
