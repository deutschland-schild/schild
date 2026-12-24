//go:build !release

package core

import (
	"slices"
	"testing"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/gate"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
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

// settingsOf is a module with settings for the websites it names.
type settingsOf []string

func (settingsOf) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }
func (settingsOf) StopSlot() modules.StopSlot   { return modules.StopSlotFeatures }
func (settingsOf) Start()                       {}
func (settingsOf) Stop()                        {}
func (s settingsOf) HasSettings(id string) bool { return slices.Contains(s, id) }

// A Caddyfile that takes a website away names it when a module has settings for
// it, and only then.
func TestSettingsLeftByTheModules(t *testing.T) {
	view := func(hosts ...string) *sites.View {
		return sites.NewView(websites.Input{Mode: websites.ModeProxy, SiteHosts: hosts})
	}
	gw := &Gateway{Gate: gate.New(gate.Settings{})}
	set := &moduleSet{running: modules.Others{settingsOf{"kept.example"}, settingsOf{"shop.example"}}}
	if err := set.connect(); err != nil {
		t.Fatal(err)
	}
	gw.modules.Store(set)
	for from, want := range map[string][]string{"shop.example": {"shop.example"}, "kept.example": nil, "other.example": nil} {
		if got := gw.settingsLeft(view(from), view("kept.example")); !slices.Equal(got, want) {
			t.Errorf("%s goes: %v, want %v", from, got, want)
		}
	}
}
