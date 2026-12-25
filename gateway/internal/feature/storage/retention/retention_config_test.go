package retention

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

// The dashboard may set exactly the days that the config may. Only a null means something else:
// in the config it is a value left out.
func TestRuntimeConfigTakesWhatTheFileTakes(t *testing.T) {
	values := []string{`"7"`, "1.5", "true", "{}", "-1", "0", "1", "30", "31", "90", "91", "730", "731"}
	texts := []string{"{}", "[]", "7", `{"unknown": 1}`}
	for _, key := range []string{"raw_ip_days", "events_days", "summaries_days"} {
		for _, v := range values {
			texts = append(texts, fmt.Sprintf(`{%q: %s}`, key, v))
		}
	}
	for _, text := range texts {
		var file RetentionConfig
		fileErr := caddy.StrictUnmarshalJSON([]byte(text), &file)
		file.SetDefaults()
		if fileErr == nil {
			fileErr = file.Check()
		}
		runtime, err := readRuntimeConfig([]byte(text))
		if (err == nil) != (fileErr == nil) {
			t.Errorf("%s: %v, and in the file %v", text, err, fileErr)
			continue
		}
		free := RetentionConfig{MaxSizeMB: 100}
		if err == nil && free.with(runtime) != file.with(RetentionRuntimeConfig{}) {
			t.Errorf("%s: %+v, and in the file %+v", text, free.with(runtime), file)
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

// A value of the config wins, and only the same one can be asked for in the dashboard.
func TestConfigWins(t *testing.T) {
	three, five := 3, 5
	file := RetentionConfig{RawIPDays: &three, MaxSizeMB: 200}
	want := RetentionInForce{RawIPDays: 3, EventsDays: 5, MaxSizeMB: 200, SummariesDays: 90}
	if got := file.with(RetentionRuntimeConfig{RawIPDays: &five, EventsDays: &five}); got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
	if got := file.Fixed(); !slices.Equal(got, []string{"raw_ip_days"}) {
		t.Errorf("fixed: %v", got)
	}
	if err := file.checkRequest(RetentionRuntimeConfig{RawIPDays: &three, EventsDays: &five}); err != nil {
		t.Errorf("the value of the config: %v", err)
	}
	if err := file.checkRequest(RetentionRuntimeConfig{RawIPDays: &five}); !errors.Is(err, ErrSetInConfig) {
		t.Errorf("another value: %v", err)
	}
}
