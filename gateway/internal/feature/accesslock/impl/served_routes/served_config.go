// Package served_routes finds everything in a config of Caddy that decides how the names of a
// website are served: routes, certificates, settings of the servers, and the blocks and
// websites of its Caddyfile. The access lock compares that before and after a reload.
package served_routes

import "github.com/deutschland-schild/schild/gateway/internal/core/modules"

// ServedConfig is a config of Caddy, with the name of the website in every handler schild,
// and the websites that were read from its Caddyfile.
type ServedConfig struct {
	JSON     []byte
	Websites *modules.WebsitesOfConfig
}

// DecidingFor is all in the config that decides a request for a name one of hosts matches: the
// routes, and the blocks the websites of these names come from, because a handler schild
// without a website of its own looks the host up in them. The order of the websites decides
// a name that two wildcard hosts match equally well. anyName: every name counts.
func (c ServedConfig) DecidingFor(hosts []string, anyName bool) ([][]string, error) {
	routes, err := routesServing(c.JSON, hosts, anyName)
	if err != nil {
		return nil, err
	}
	return [][]string{routes, blocksServing(c.Websites.Blocks, hosts, anyName), websitesServing(c.Websites.Websites, hosts, anyName)}, nil
}
