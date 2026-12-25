//go:build !release

package main

// retireSiteConfigDashboardAllowedHosts keeps the numbers of the vectors of
// dashboard.allowed_hosts: the settings of the dashboard lie with its Caddy module
// (RFC-0153), and schild.yaml has no such section.
func retireSiteConfigDashboardAllowedHosts(g *gen) {
	const c = "config/schild"
	for range 2 {
		g.retire(c, true)
	}
	for range 5 {
		g.retire(c, false)
	}
}

// retireSiteConfigDashboardTLS keeps the numbers of the vectors of dashboard.tls, as
// retireSiteConfigDashboardAllowedHosts does.
func retireSiteConfigDashboardTLS(g *gen) {
	const c = "config/schild"
	for range 3 {
		g.retire(c, true)
	}
	for range 3 {
		g.retire(c, false)
	}
}
