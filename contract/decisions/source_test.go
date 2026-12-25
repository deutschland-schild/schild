package decisions

import (
	"encoding/json"
	"testing"
)

// The text of a source is stored for long and goes to other gateways: it never changes.
func TestSourceKeepsItsText(t *testing.T) {
	for text, want := range map[string]Source{
		"crs":                        CRS,
		"dashboard":                  Dashboard,
		"behaviour":                  AnyBehaviour,
		"behaviour:login_bruteforce": Behaviour("login_bruteforce"),
		"ratelimit:contact":          RateLimit("contact"),
		"agent:tok_1":                Agent("tok_1"),
		"crowdsec:60000000":          CrowdSec("60000000"),
		"limit:too_many_args":        Limit("too_many_args"),
		"distributed:shape":          DistributedShape,
		"of_a_later_version:a:b":     NewSource("of_a_later_version", "a:b"),
		"":                           {},
	} {
		var read struct{ S Source }
		if err := json.Unmarshal([]byte(`{"S":"`+text+`"}`), &read); err != nil || read.S != want {
			t.Errorf("JSON %q is read as %#v (%v), want %#v", text, read.S, err, want)
		}
		if out, err := json.Marshal(want); err != nil || string(out) != `"`+text+`"` {
			t.Errorf("%#v is written as %s (%v), want %q", want, out, err, text)
		}
		column, _ := want.Value()
		var stored Source
		if err := stored.Scan(column); err != nil || column != text || stored != want {
			t.Errorf("the database keeps %#v as %v and reads %#v (%v)", want, column, stored, err)
		}
	}
	if err := new(Source).Scan(int64(1)); err == nil {
		t.Error("a number is read as a source")
	}
}

func TestSourceCovers(t *testing.T) {
	for _, tc := range []struct {
		filter, source Source
		want           bool
	}{
		{NewSource("agent", ""), Agent("tok_1"), true},
		{Agent("tok_1"), Agent("tok_1"), true},
		{Agent("tok_1"), Agent("tok_10"), false},
		{AnyBehaviour, RateLimit("behaviour"), false},
		{Dashboard, Dashboard, true},
	} {
		if got := tc.filter.Covers(tc.source); got != tc.want {
			t.Errorf("%q covers %q: %v, want %v", tc.filter, tc.source, got, tc.want)
		}
	}
}
