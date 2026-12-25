package decisions

import (
	"encoding/json"
	"testing"
)

func TestNewIncidentIsWellFormedAndRarelyRepeats(t *testing.T) {
	seen := map[Incident]bool{}
	for range 1000 {
		i := NewIncident()
		if !i.WellFormed() {
			t.Fatalf("%q is no incident number", i)
		}
		seen[i] = true
	}
	if len(seen) < 990 {
		t.Fatalf("%d different numbers of 1000", len(seen))
	}
}

func TestParseIncident(t *testing.T) {
	if i, err := ParseIncident("K7QM-2D4X"); err != nil || i.String() != "K7QM-2D4X" || i.IsZero() {
		t.Errorf("a number of the block page: %q, %v", i, err)
	}
	for _, text := range []string{"", "k7qm-2d4x", "K7QM2D4X", "K7QM-2D4", "K7QM-2D4XX", "K7QM-2D4I", "K7QM-2D40", " K7QM-2D4X"} {
		if i, err := ParseIncident(text); err == nil || !i.IsZero() {
			t.Errorf("%q was read as %q", text, i)
		}
	}
}

// Every gateway of a group shows the number of one wave, whatever its version: the number of a
// hash must never change.
func TestIncidentOfHashIsTheSameForever(t *testing.T) {
	for hash, want := range map[uint64]string{0: "AAAA-AAAA", 0x0706050403020100: "ABCD-EFGH", 0xffffffffffffffff: "9999-9999"} {
		if got := IncidentOfHash(hash).String(); got != want {
			t.Errorf("hash %x: %q, want %q", hash, got, want)
		}
	}
}

// A record of another gateway may carry a number that this one would not draw. It is kept as it
// came, or the lift of the record would miss its block.
func TestIncidentKeepsTheTextOfARecord(t *testing.T) {
	type record struct {
		Incident Incident `json:"incident,omitzero"`
	}
	for _, text := range []string{`{"incident":"K7QM-2D4X"}`, `{"incident":"from-another-version"}`, `{}`} {
		var r record
		if err := json.Unmarshal([]byte(text), &r); err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		if b, err := json.Marshal(r); err != nil || string(b) != text {
			t.Errorf("%s was written as %s, %v", text, b, err)
		}
		stored, err := r.Incident.Value()
		if err != nil {
			t.Fatal(err)
		}
		var read Incident
		if err := read.Scan(stored); err != nil || read != r.Incident {
			t.Errorf("%s: from the database %q, %v", text, read, err)
		}
	}
}
