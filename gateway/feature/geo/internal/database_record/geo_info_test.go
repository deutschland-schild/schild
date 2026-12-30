package database_record

import (
	"net/netip"
	"testing"

	"github.com/deutschland-schild/schild/contract/netclass"
)

func TestClassify(t *testing.T) {
	a := netip.MustParseAddr("203.0.113.1")
	cases := map[string]netclass.Class{"Hetzner Online GmbH": netclass.Hosting, "Deutsche Telekom AG": netclass.Residential, "Freie Universitaet Berlin": netclass.Education, "": netclass.Unknown, "Some Org": netclass.Unknown}
	for org, want := range cases {
		if got := guessNetClass(a, org); got != want {
			t.Errorf("%s: %s want %s", org, got, want)
		}
	}
}
