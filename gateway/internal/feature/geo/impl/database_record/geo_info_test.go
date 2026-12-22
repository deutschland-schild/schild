package database_record

import (
	"net/netip"
	"testing"
)

func TestClassify(t *testing.T) {
	a := netip.MustParseAddr("203.0.113.1")
	cases := map[string]string{"Hetzner Online GmbH": "hosting", "Deutsche Telekom AG": "residential", "Freie Universitaet Berlin": "education", "": "unknown", "Some Org": "unknown"}
	for org, want := range cases {
		if got := guessNetClass(a, org); got != want {
			t.Errorf("%s: %s want %s", org, got, want)
		}
	}
}
