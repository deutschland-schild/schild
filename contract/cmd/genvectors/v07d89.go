//go:build !release

package main

// D89 (2026-11-18): there is no protection mode, and schild.yaml has no key for one. The
// test profile observes on its own.
func genSiteConfigNoProtectionMode(g *gen) {
	const c = "config/schild"
	g.retireAll(c, 3, 0) // no-mode, test-profile-no-mode, test-profile-autoblock (no mode at all any more)
}
