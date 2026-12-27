//go:build !release

package test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
)

// A number of days set in the config is fixed: the dashboard shows it and cannot change it. One
// that the config leaves out can be changed.
func TestRetentionOfTheConfigIsFixed(t *testing.T) {
	apptest.Parallel(t)
	h := apptest.New(t, apptest.Options{ModuleSettings: map[string]string{"storage": `{"keep_raw_ips": "7d", "max_size": 209715200}`}})
	h.Login()
	type settings struct {
		Retention struct {
			RawIPDays  int      `json:"keep_raw_ips_days"`
			EventsDays int      `json:"keep_events_days"`
			MaxSizeMB  int      `json:"max_size_mb"`
			Fixed      []string `json:"fixed"`
		} `json:"storage"`
	}
	patch := func(values map[string]any, status int) (s settings, body string) {
		t.Helper()
		code, b := h.API("PATCH", "/settings", map[string]any{"storage": values})
		if code != status {
			t.Fatalf("%v: got %d want %d: %s", values, code, status, b)
		}
		_ = json.Unmarshal(b, &s)
		return s, string(b)
	}
	if _, body := patch(map[string]any{"keep_raw_ips_days": 3, "keep_events_days": 5}, 409); !strings.Contains(body, "config_limit") || !strings.Contains(body, "Caddyfile") {
		t.Errorf("the refusal: %s", body)
	}
	s, _ := patch(map[string]any{"keep_raw_ips_days": 7, "keep_events_days": 21}, 200)
	if r := s.Retention; r.RawIPDays != 7 || r.EventsDays != 21 || r.MaxSizeMB != 200 || !slices.Equal(r.Fixed, []string{"keep_raw_ips_days"}) {
		t.Errorf("%+v", r)
	}
}
