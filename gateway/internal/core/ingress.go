package core

import (
	"slices"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
)

// settingsLeft names the websites of cur that next no longer has and that
// have settings that follow the name of the website, such as a browser check or
// a crawler rule: nothing refuses the change.
func (gw *Gateway) settingsLeft(cur, next *sites.View) []string {
	var out []string
	with := gw.modules.Load().hasWebsiteSettings
	for _, w := range cur.Websites() {
		if _, ok := next.Website(w.ID); ok {
			continue
		}
		if slices.ContainsFunc(with, func(m modules.HasWebsiteSettings) bool { return m.HasSettings(w.ID) }) {
			out = append(out, w.ID)
		}
	}
	return out
}
