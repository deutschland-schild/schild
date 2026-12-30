package events

import (
	"testing"

	"github.com/deutschland-schild/schild/contract/netclass"
)

func TestBlockLadder(t *testing.T) {
	for _, c := range []struct {
		nc          netclass.Class
		level, want int
	}{
		{netclass.Hosting, 1, 900}, {netclass.Hosting, 3, 86400}, {netclass.Hosting, 4, 604800}, {netclass.Hosting, 9, 604800},
		{netclass.Residential, 3, 14400}, {netclass.Residential, 4, 86400}, {netclass.VPN, 6, 86400}, {netclass.Unknown, 0, 900},
	} {
		if got := BlockDurationS(c.nc, c.level); got != c.want {
			t.Errorf("%s level %d: %d, want %d", c.nc, c.level, got, c.want)
		}
	}
	if LadderHosting[len(LadderHosting)-1] != MaxBlockHostingS || LadderDefault[len(LadderDefault)-1] != MaxBlockDefaultS {
		t.Error("caps differ from the last ladder steps")
	}
}
