package retention

import (
	"fmt"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/config"
)

// The dashboard may set exactly what the config file may, so a stored value never
// makes a config that schild.yaml could not have.
func TestRuntimeConfigTakesWhatTheFileTakes(t *testing.T) {
	values := []string{"null", `"7"`, "1.5", "7.0", "true", "{}", "-1", "0", "1", "30", "31", "90", "91", "730", "731"}
	texts := []string{"{}", "null", "[]", "7", `{"unknown": 1}`, `{"RAW_IP_DAYS": 3}`}
	for _, key := range []string{"raw_ip_days", "events_days", "summaries_days"} {
		for _, v := range values {
			texts = append(texts, fmt.Sprintf(`{%q: %s}`, key, v))
		}
	}
	for _, text := range texts {
		site, fileErr := config.ParseSiteJSON([]byte(`{"config_version": 0, "node_name": "gw-1", "upstream": {"url": "http://127.0.0.1:9"}, "retention": ` + text + `}`))
		runtime, err := readRuntimeConfig([]byte(text))
		if (err == nil) != (fileErr == nil) {
			t.Errorf("%s: %v, and in the file %v", text, err, fileErr)
			continue
		}
		defaults := RetentionConfig{RawIPDays: 14, EventsDays: 14, MaxSizeMB: 100, SummariesDays: 90}
		if err == nil && effectiveConfig(defaults, runtime) != RetentionConfig(site.Retention) {
			t.Errorf("%s: %+v, and in the file %+v", text, effectiveConfig(defaults, runtime), site.Retention)
		}
	}
}

// Whoever reads the error has to find the value.
func TestRuntimeConfigErrorNamesTheKey(t *testing.T) {
	for text, want := range map[string]string{
		`{"raw_ip_days": 31}`:     "retention.raw_ip_days: 31 is not between 1 and 30",
		`{"events_days": 0}`:      "retention.events_days: 0 is not between 1 and 90",
		`{"summaries_days": 731}`: "retention.summaries_days: 731 is not between 1 and 730",
		`{"events_days": null}`:   "retention.events_days: null",
	} {
		if _, err := readRuntimeConfig([]byte(text)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", text, err, want)
		}
	}
}
