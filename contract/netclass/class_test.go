package netclass

import (
	"encoding/json"
	"testing"
)

func TestSharedAddresses(t *testing.T) {
	for _, c := range append([]Class{{}}, Classes...) {
		customers := c == CGNAT || c == Mobile
		if c.SharedByCustomers() != customers || c.Shared() != (customers || c == Tor) {
			t.Errorf("%q: shared %v, by customers %v", c, c.Shared(), c.SharedByCustomers())
		}
	}
}

func TestAClassReadsBackWhatItWrote(t *testing.T) {
	type network struct {
		Class Class `json:"net_class,omitzero"`
	}
	for _, text := range []string{`{"net_class":"hosting"}`, `{}`, `{"net_class":"satellite"}`} {
		var n network
		if err := json.Unmarshal([]byte(text), &n); err != nil {
			t.Fatal(err)
		}
		if out, err := json.Marshal(n); err != nil || string(out) != text {
			t.Errorf("%s became %s, %v", text, out, err)
		}
		stored, _ := n.Class.Value()
		var back Class
		if err := back.Scan(stored); err != nil || back != n.Class {
			t.Errorf("%s: the database gave back %q, %v", text, back, err)
		}
	}
}

func TestParse(t *testing.T) {
	for _, c := range Classes {
		if got, err := Parse(c.String()); err != nil || got != c || got.OrUnknown() != c {
			t.Errorf("%q: %q, %v", c, got, err)
		}
	}
	for _, name := range []string{"", "satellite", "Tor"} {
		if got, err := Parse(name); err == nil || !got.IsZero() || (Class{name}).OrUnknown() != Unknown {
			t.Errorf("%q is taken as %q", name, got)
		}
	}
}
