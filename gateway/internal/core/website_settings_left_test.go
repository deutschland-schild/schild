//go:build !release

package core

import (
	"slices"
	"testing"

	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/gate"
)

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
