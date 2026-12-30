package retention

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
)

// The dashboard may set exactly the numbers of days that the config may.
func TestRuntimeConfigTakesWhatTheFileTakes(t *testing.T) {
	for _, key := range []string{"keep_raw_ips", "keep_events", "keep_summaries"} {
		for _, days := range []int{-1, 0, 1, 30, 31, 90, 91, 730, 731} {
			var file RetentionConfig
			if err := caddy.StrictUnmarshalJSON(fmt.Appendf(nil, `{%q: "%dd"}`, key, days), &file); err != nil {
				t.Fatal(err)
			}
			file.SetDefaults()
			fileErr := file.Check()
			runtime, err := readRuntimeConfig(fmt.Appendf(nil, `{"%s_days": %d}`, key, days))
			if (err == nil) != (fileErr == nil) {
				t.Errorf("%s, %d days: %v, and in the file %v", key, days, err, fileErr)
				continue
			}
			free := RetentionConfig{MaxSize: defaultMaxSize}
			if err == nil && free.with(runtime) != file.with(RetentionRuntimeConfig{}) {
				t.Errorf("%s, %d days: %+v, and in the file %+v", key, days, free.with(runtime), file)
			}
		}
	}
}

func TestRuntimeConfigThatIsNone(t *testing.T) {
	for _, text := range []string{"[]", "7", `{"unknown": 1}`, `{"events_days": 7}`, `{"keep_events_days": "7"}`, `{"keep_events_days": 1.5}`, `{"keep_events_days": true}`, `{"keep_events_days": {}}`} {
		if _, err := readRuntimeConfig([]byte(text)); err == nil {
			t.Errorf("%s is taken", text)
		}
	}
	if _, err := readRuntimeConfig([]byte("{}")); err != nil {
		t.Error(err)
	}
}

func TestConfigThatIsRefused(t *testing.T) {
	for text, want := range map[string]string{
		`{"keep_events": "36h"}`: "storage.keep_events: 36h is not a whole number of days",
		`{"max_size": 9999999}`:  "storage.max_size: 9999999B is not between 10MB and 100GB",
	} {
		var file RetentionConfig
		if err := caddy.StrictUnmarshalJSON([]byte(text), &file); err != nil {
			t.Fatal(err)
		}
		file.SetDefaults()
		if err := file.Check(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", text, err, want)
		}
	}
}

// Whoever reads the error has to find the value.
func TestRuntimeConfigErrorNamesTheKey(t *testing.T) {
	for text, want := range map[string]string{
		`{"keep_raw_ips_days": 31}`:    "storage.keep_raw_ips_days: 31 is not between 1 and 30",
		`{"keep_events_days": 0}`:      "storage.keep_events_days: 0 is not between 1 and 90",
		`{"keep_summaries_days": 731}`: "storage.keep_summaries_days: 731 is not between 1 and 730",
		`{"keep_events_days": null}`:   "storage.keep_events_days: null",
	} {
		if _, err := readRuntimeConfig([]byte(text)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", text, err, want)
		}
	}
}

// A value of the config wins, and only the same one can be asked for in the dashboard.
func TestConfigWins(t *testing.T) {
	three, five := 3, 5
	threeDays := caddy.Duration(3 * duration_settings.Day)
	file := RetentionConfig{KeepRawIPs: &threeDays, MaxSize: 200 << 20}
	want := RetentionInForce{RawIPDays: 3, EventsDays: 5, MaxSizeMB: 200, SummariesDays: 90}
	if got := file.with(RetentionRuntimeConfig{RawIPDays: &five, EventsDays: &five}); got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
	if got := file.Fixed(); !slices.Equal(got, []string{"keep_raw_ips_days"}) {
		t.Errorf("fixed: %v", got)
	}
	if err := file.checkRequest(RetentionRuntimeConfig{RawIPDays: &three, EventsDays: &five}); err != nil {
		t.Errorf("the value of the config: %v", err)
	}
	if err := file.checkRequest(RetentionRuntimeConfig{RawIPDays: &five}); !errors.Is(err, ErrSetInConfig) {
		t.Errorf("another value: %v", err)
	}
}
