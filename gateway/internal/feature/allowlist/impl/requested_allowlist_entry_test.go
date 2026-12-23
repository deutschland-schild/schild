package impl

import (
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
)

func TestValidate(t *testing.T) {
	now := time.Date(2026, 10, 26, 12, 0, 0, 0, time.UTC)
	e, errs := ValidateAllowlistEntry(RequestedAllowlistEntry{IP: "203.0.113.42", Label: "Meine IP", Level: allowlist.AllowNoBlock, TTL: "7d"}, now)
	if len(errs) != 0 || e.Expires != "2026-11-02T12:00:00Z" {
		t.Fatalf("%v %+v", errs, e)
	}
	for _, in := range []RequestedAllowlistEntry{
		{CIDR: "0.0.0.0/0", Label: "x", Level: allowlist.AllowNoBlock},
		{CIDR: "::/0", Label: "x", Level: allowlist.AllowNoBlock},
		{IP: "1.2.3.4", CIDR: "1.2.3.0/24", Label: "x", Level: allowlist.AllowNoBlock},
		{IP: "1.2.3.4", Label: "", Level: allowlist.AllowNoBlock},
		{IP: "1.2.3.4", Label: "x", Level: "allow"},
		{IP: "1.2.3.4", Label: "x", Level: allowlist.AllowNoBlock, TTL: "1y"},
		{Host: "not a host", Label: "x", Level: allowlist.AllowNoBlock},
	} {
		if _, errs := ValidateAllowlistEntry(in, now); len(errs) == 0 {
			t.Errorf("accepted %+v", in)
		}
	}
}
