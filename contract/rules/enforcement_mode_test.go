package rules

import (
	"encoding/json"
	"testing"
)

func TestEnforcementModeInJSON(t *testing.T) {
	type settings struct {
		Mode EnforcementMode `json:"mode,omitzero"`
	}
	for text, want := range map[string]EnforcementMode{`{"mode":"off"}`: EnforcementOff, `{"mode":"detect"}`: EnforcementDetect, `{"mode":"block"}`: EnforcementBlock, `{}`: {}} {
		var got settings
		if err := json.Unmarshal([]byte(text), &got); err != nil || got.Mode != want || got.Mode.IsZero() != (text == `{}`) {
			t.Errorf("%s: %+v %v, want %s", text, got, err, want)
		}
		if out, err := json.Marshal(got); err != nil || string(out) != text {
			t.Errorf("%s became %s (%v)", text, out, err)
		}
	}
	for _, text := range []string{`{"mode":"blok"}`, `{"mode":""}`, `{"mode":"Block"}`, `{"mode":1}`} {
		if err := json.Unmarshal([]byte(text), new(settings)); err == nil {
			t.Errorf("%s was taken", text)
		}
	}
}
