package config

import (
	"testing"
	"time"
)

func TestSiteWideRouteAndPer(t *testing.T) {
	for r, want := range map[string]bool{"/**": true, "/*": true, "/*/**": true, "/": false, "/api/**": false, "/*.php": false} {
		if SiteWideRoute(r) != want {
			t.Errorf("SiteWideRoute(%q) != %v", r, want)
		}
	}
	for p, want := range map[string]time.Duration{"1s": time.Second, "10m": 10 * time.Minute, "24h": 24 * time.Hour} {
		if d, err := ParsePer(p); err != nil || d != want {
			t.Errorf("ParsePer(%q) = %v, %v", p, d, err)
		}
	}
	for _, p := range []string{"", "0s", "25h", "1d", "m"} {
		if _, err := ParsePer(p); err == nil {
			t.Errorf("ParsePer(%q) accepted", p)
		}
	}
}
