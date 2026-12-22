//go:build !release

package app

import (
	"slices"
	"testing"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
)

// FEAT-02, FEAT-04: settings under websites for an id that no website has are named,
// so the start and every load of the Caddyfile can warn.
func TestWebsiteSettingsLeft(t *testing.T) {
	v := sites.NewView(websites.Input{Mode: websites.ModeProxy, SiteHosts: []string{"shop.example", "www.shop.example"}})
	cfg := &config.Site{Websites: map[string]config.Website{"shop.example": {}, "www.shop.example": {}, "old.example": {}}}
	if got, want := websiteSettingsLeft(cfg, v), []string{"old.example", "www.shop.example"}; !slices.Equal(got, want) {
		t.Errorf("ids without a website: %v, want %v", got, want)
	}
	if got := websiteSettingsLeft(&config.Site{}, v); len(got) != 0 {
		t.Errorf("no settings: %v", got)
	}
}
