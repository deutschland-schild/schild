//go:build !release

package main

// D63 (2026-11-04): every record keeps the real (redacted) path; the switch
// monitoring.requests.raw_paths is gone. The settings of the monitoring lie with the module
// now (RFC-0153), so the number of the vector for it, requests-raw-paths-false, stays unused.
func genSiteConfigRequestRingPaths(g *gen) {
	g.retire("config/schild", false)
}
