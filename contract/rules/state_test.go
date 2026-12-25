package rules

import (
	"encoding/json"
	"testing"
)

func TestStateInJSON(t *testing.T) {
	type settings struct {
		State State `json:"state,omitzero"`
	}
	for text, want := range map[string]State{`{"state":"off"}`: StateOff, `{"state":"detect"}`: StateDetect, `{"state":"block"}`: StateBlock, `{}`: {}} {
		var got settings
		if err := json.Unmarshal([]byte(text), &got); err != nil || got.State != want || got.State.IsZero() != (text == `{}`) {
			t.Errorf("%s: %+v %v, want %s", text, got, err, want)
		}
		if out, err := json.Marshal(got); err != nil || string(out) != text {
			t.Errorf("%s became %s (%v)", text, out, err)
		}
	}
	for _, text := range []string{`{"state":"blok"}`, `{"state":""}`, `{"state":"Block"}`, `{"state":1}`} {
		if err := json.Unmarshal([]byte(text), new(settings)); err == nil {
			t.Errorf("%s was taken", text)
		}
	}
}
