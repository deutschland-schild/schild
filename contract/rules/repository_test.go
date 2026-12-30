package rules

import (
	"encoding/json"
	"testing"
)

func TestRepositoryInJSON(t *testing.T) {
	type rule struct {
		Repository Repository `json:"repository,omitzero"`
	}
	for text, want := range map[string]Repository{`{"repository":"crs"}`: RepoCRS, `{"repository":"crowdsec"}`: RepoCrowdsec, `{"repository":"local"}`: RepoLocal, `{}`: {}} {
		var got rule
		if err := json.Unmarshal([]byte(text), &got); err != nil || got.Repository != want || got.Repository.IsZero() != (text == `{}`) {
			t.Errorf("%s: %+v %v, want %s", text, got, err, want)
		}
		if out, err := json.Marshal(got); err != nil || string(out) != text {
			t.Errorf("%s became %s (%v)", text, out, err)
		}
	}
	for _, text := range []string{`{"repository":"other"}`, `{"repository":""}`, `{"repository":"CRS"}`} {
		if err := json.Unmarshal([]byte(text), new(rule)); err == nil {
			t.Errorf("%s was taken", text)
		}
	}
}
