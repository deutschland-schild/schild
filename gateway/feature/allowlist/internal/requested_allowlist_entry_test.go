package internal

import (
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/allow"
)

func TestValidate(t *testing.T) {
	now := time.Date(2026, 10, 26, 12, 0, 0, 0, time.UTC)
	e, errs := RequestedAllowlistEntry{IP: "203.0.113.42", Label: "Meine IP", Level: allow.NoBlock, TTL: allow.SevenDays}.Validate(now)
	if len(errs) != 0 || e.Expires.String() != "2026-11-02T12:00:00Z" {
		t.Fatalf("%v %+v", errs, e)
	}
	qe, qerrs := RequestedAllowlistEntry{IP: "198.51.100.10", Label: "Monitor", Level: allow.BypassWAF, Quiet: true, TTL: allow.SevenDays}.Validate(now)
	if len(qerrs) != 0 || !qe.Quiet {
		t.Fatalf("quiet bypass: %v %+v", qerrs, qe)
	}
	for _, in := range []RequestedAllowlistEntry{
		{CIDR: "0.0.0.0/0", Label: "x", Level: allow.NoBlock},
		{CIDR: "::/0", Label: "x", Level: allow.NoBlock},
		{IP: "1.2.3.4", CIDR: "1.2.3.0/24", Label: "x", Level: allow.NoBlock},
		{IP: "1.2.3.4", Label: "", Level: allow.NoBlock},
		{IP: "1.2.3.4", Label: "x", Level: allow.Level{}},
		{IP: "1.2.3.4", Label: "x", Level: allow.NoBlock, Quiet: true},
		{Host: "not a host", Label: "x", Level: allow.NoBlock},
	} {
		if _, errs := in.Validate(now); len(errs) == 0 {
			t.Errorf("accepted %+v", in)
		}
	}
}
