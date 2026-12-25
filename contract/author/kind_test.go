package author

import (
	"encoding/json"
	"testing"
)

func TestAKindReadsBackWhatItWrote(t *testing.T) {
	type change struct {
		By Kind `json:"by,omitzero"`
	}
	for _, text := range []string{`{"by":"dashboard"}`, `{"by":"integration"}`, `{}`, `{"by":"someone new"}`} {
		var c change
		if err := json.Unmarshal([]byte(text), &c); err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		if out, err := json.Marshal(c); err != nil || string(out) != text {
			t.Errorf("%s became %s, %v", text, out, err)
		}
		stored, _ := c.By.Value()
		var back Kind
		if err := back.Scan(stored); err != nil || back != c.By {
			t.Errorf("%s: the database gave back %v, %v", text, back, err)
		}
	}
}

func TestParseKind(t *testing.T) {
	for _, k := range Kinds {
		if got, err := ParseKind(k.String()); err != nil || got != k {
			t.Errorf("%s: %v, %v", k, got, err)
		}
	}
	for _, name := range []string{"", "operator", "CLI"} {
		if got, err := ParseKind(name); err == nil || !got.IsZero() {
			t.Errorf("%q is taken as %v", name, got)
		}
	}
}
