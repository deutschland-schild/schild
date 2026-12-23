//go:build !release

package main

// The vectors of v0.4 (MVP-21) for the settings of the monitoring: 5 valid and 17 invalid
// ones. The settings lie with the module now (RFC-0153); the numbers stay unused.
func genSiteConfigV04Monitoring(g *gen) {
	const c = "config/schild"
	for range 5 {
		g.retire(c, true)
	}
	for range 17 {
		g.retire(c, false)
	}
}
