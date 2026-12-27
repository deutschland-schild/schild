package waf

import "testing"

// A gateway without the module refuses requests while one repository is on, and also when it
// cannot tell.
func TestSwitchedOn(t *testing.T) {
	t.Parallel()
	for stored, want := range map[string]bool{
		"":                              false,
		`{}`:                            false,
		`{"crs":{"mode":"off"}}`:        false,
		`{"crs":{"paranoia_level":2}}`:  false,
		`{"crs":{"mode":"detect"}}`:     true,
		`{"crowdsec":{"mode":"block"}}`: true,
		`[]`:                            true,
		`{"crs":{"mode":"new mode"}}`:   true,
	} {
		if on := SwitchedOn([]byte(stored)); (len(on) > 0) != want {
			t.Errorf("%s switches on %v", stored, on)
		}
	}
}
