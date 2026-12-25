package rules

import (
	"encoding/json"
	"testing"
)

func TestAnEffectReadsBackWhatItWrote(t *testing.T) {
	for _, text := range []string{`{"effect":"would_block","limited_by":"gateway_observe"}`, `{"effect":""}`, `{"effect":"later"}`} {
		var e RepositoryEffect
		if err := json.Unmarshal([]byte(text), &e); err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		if out, err := json.Marshal(e); err != nil || string(out) != text {
			t.Errorf("%s became %s, %v", text, out, err)
		}
	}
}

func TestParseStatusRefusesWhatIsNoStatus(t *testing.T) {
	for _, s := range Statuses {
		if got, err := ParseStatus(s.String()); err != nil || got != s {
			t.Errorf("%s: %v, %v", s, got, err)
		}
	}
	for _, text := range []string{"", "off", "Active"} {
		if got, err := ParseStatus(text); err == nil || !got.IsZero() {
			t.Errorf("%q is taken as %v", text, got)
		}
	}
}
