package config

import (
	"encoding/json"
	"testing"
	"time"
)

func TestParsePeriod(t *testing.T) {
	for text, want := range map[string]time.Duration{"1s": time.Second, "59s": 59 * time.Second, "1m": time.Minute, "10m": 10 * time.Minute, "1h": time.Hour, "24h": 24 * time.Hour} {
		if p, err := ParsePeriod(text); err != nil || p != PeriodOf(want) || p.Length() != want || p.String() != text {
			t.Errorf("ParsePeriod(%q) = %v, %v", text, p, err)
		}
	}
	for _, text := range []string{"", "0s", "60s", "90s", "1440m", "25h", "1d", "m", "1h30m", "01m", "+1m", "1.0m", "-1m", "1000ms"} {
		if p, err := ParsePeriod(text); err == nil || p.WellFormed() {
			t.Errorf("ParsePeriod(%q) accepted", text)
		}
	}
}

func TestAPeriodReadsBackWhatItWrote(t *testing.T) {
	for _, text := range []string{`{"per":"10m"}`, `{"per":"90s"}`, `{"per":""}`} {
		var limit struct {
			Per Period `json:"per"`
		}
		if err := json.Unmarshal([]byte(text), &limit); err != nil {
			t.Fatal(err)
		}
		if out, err := json.Marshal(limit); err != nil || string(out) != text {
			t.Errorf("%s became %s, %v", text, out, err)
		}
	}
}
