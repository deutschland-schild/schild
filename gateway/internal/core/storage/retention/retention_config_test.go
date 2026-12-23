package retention

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/config"
)

// The dashboard may set exactly what the config file may, so a stored value never
// makes a config that schild.yaml could not have.
func TestRuntimeConfigTakesWhatTheFileTakes(t *testing.T) {
	values := []string{"null", `"7"`, "1.5", "7.0", "true", "{}", "-1", "0", "1", "30", "31", "90", "91", "730", "731"}
	parts := []string{"{}", "null", "[]", "7", `{"unknown": 1}`, `{"RAW_IP_DAYS": 3}`}
	for _, key := range []string{"raw_ip_days", "events_days", "summaries_days"} {
		for _, v := range values {
			parts = append(parts, fmt.Sprintf(`{%q: %s}`, key, v))
		}
	}
	for _, part := range parts {
		site, fileErr := config.ParseSiteJSON([]byte(`{"config_version": 0, "node_name": "gw-1", "upstream": {"url": "http://127.0.0.1:9"}, "retention": ` + part + `}`))
		runtime, err := TakeRuntimeConfig(stored(t, `{"retention": `+part+`}`))
		if (err == nil) != (fileErr == nil) {
			t.Errorf("%s: %v, and in the file %v", part, err, fileErr)
			continue
		}
		defaults := RetentionConfig{RawIPDays: 14, EventsDays: 14, MaxSizeMB: 100, SummariesDays: 90}
		if err == nil && EffectiveConfig(defaults, runtime) != RetentionConfig(site.Retention) {
			t.Errorf("%s: %+v, and in the file %+v", part, EffectiveConfig(defaults, runtime), site.Retention)
		}
	}
}

// Whoever reads the error has to find the value.
func TestRuntimeConfigErrorNamesTheKey(t *testing.T) {
	for part, want := range map[string]string{
		`{"raw_ip_days": 31}`:     "retention.raw_ip_days: 31 is not between 1 and 30",
		`{"events_days": 0}`:      "retention.events_days: 0 is not between 1 and 90",
		`{"summaries_days": 731}`: "retention.summaries_days: 731 is not between 1 and 730",
		`{"events_days": null}`:   "retention.events_days: null",
	} {
		if _, err := TakeRuntimeConfig(stored(t, `{"retention": `+part+`}`)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", part, err, want)
		}
	}
}

// The gateways of a group compare the stored settings field by field, so a change
// writes its own fields only and leaves the other parts alone.
func TestRuntimeConfigPutInto(t *testing.T) {
	days := 5
	for _, c := range []struct {
		before string
		change RetentionRuntimeConfig
		after  string
	}{
		{`{}`, RetentionRuntimeConfig{RawIPDays: &days}, `{"retention":{"raw_ip_days":5}}`},
		{`{}`, RetentionRuntimeConfig{}, `{"retention":{}}`},
		{`{"rules":{"crs":{"state":"off"}},"retention":{"events_days":30,"raw_ip_days":3}}`, RetentionRuntimeConfig{RawIPDays: &days},
			`{"retention":{"events_days":30,"raw_ip_days":5},"rules":{"crs":{"state":"off"}}}`},
	} {
		s := stored(t, c.before)
		c.change.PutInto(s)
		if b, _ := json.Marshal(s); string(b) != c.after {
			t.Errorf("%s: %s, want %s", c.before, b, c.after)
		}
	}
}

func TestTakeRuntimeConfigLeavesTheOtherParts(t *testing.T) {
	s := stored(t, `{"rules":{"crs":{"state":"off"}},"retention":{"events_days":30}}`)
	c, err := TakeRuntimeConfig(s)
	if err != nil || c.EventsDays == nil || *c.EventsDays != 30 || c.RawIPDays != nil || c.SummariesDays != nil {
		t.Errorf("%+v, %v", c, err)
	}
	if !reflect.DeepEqual(s, stored(t, `{"rules":{"crs":{"state":"off"}}}`)) {
		t.Errorf("left: %v", s)
	}
}

func stored(t *testing.T, text string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		t.Fatal(err)
	}
	return m
}
