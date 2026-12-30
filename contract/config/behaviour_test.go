package config

import (
	"testing"
)

func TestWebsiteWideRoute(t *testing.T) {
	for r, want := range map[string]bool{"/**": true, "/*": true, "/*/**": true, "/": false, "/api/**": false, "/*.php": false} {
		if WebsiteWideRoute(r) != want {
			t.Errorf("WebsiteWideRoute(%q) != %v", r, want)
		}
	}
}
