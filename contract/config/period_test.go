package config

import (
	"encoding/json"
	"testing"
	"time"
)

func TestAPeriodIsTheNumberOfItsSeconds(t *testing.T) {
	for text, want := range map[string]time.Duration{`1`: time.Second, `90`: 90 * time.Second, `600`: 10 * time.Minute, `86400`: 24 * time.Hour} {
		var p Period
		if err := json.Unmarshal([]byte(text), &p); err != nil || p != PeriodOf(want) || p.Check() != nil {
			t.Errorf("%s became %v, %v, %v", text, p, err, p.Check())
		}
		if out, err := json.Marshal(p); err != nil || string(out) != text {
			t.Errorf("%s became %s, %v", text, out, err)
		}
	}
	for _, text := range []string{`0`, `86401`, `-1`, `9223372036854775807`, `1.5`, `"1m"`} {
		var p Period
		if err := json.Unmarshal([]byte(text), &p); err == nil && p.Check() == nil {
			t.Errorf("%s accepted as %v", text, p)
		}
	}
	if PeriodOf(1500*time.Millisecond).Check() == nil {
		t.Error("half a second accepted")
	}
}
