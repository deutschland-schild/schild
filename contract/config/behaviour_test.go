package config

import (
	"testing"
)

func TestSiteWideRoute(t *testing.T) {
	for r, want := range map[string]bool{"/**": true, "/*": true, "/*/**": true, "/": false, "/api/**": false, "/*.php": false} {
		if SiteWideRoute(r) != want {
			t.Errorf("SiteWideRoute(%q) != %v", r, want)
		}
	}
}
