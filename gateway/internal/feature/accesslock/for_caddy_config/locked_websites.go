package for_caddy_config

import (
	"fmt"
	"slices"
	"strings"

	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// ServedConfig is a config of Caddy, with the name of the website in every handler schild,
// and the websites that were read from its Caddyfile.
type ServedConfig struct {
	JSON     []byte
	Websites *modules.WebsitesOfConfig
}

// CheckLockedWebsites refuses next when it takes a website of locked out of how running
// serves it. These are the ids of the websites with an access lock or a maintenance mode.
func CheckLockedWebsites(locked []string, running, next ServedConfig) error {
	gone, err := lockedAndGone(locked, running, next)
	if err != nil {
		return err
	}
	if len(gone) > 0 {
		return fmt.Errorf("the access lock or the maintenance mode is on for %s, and the new Caddyfile changes how its names are served. While it is on, every block that serves a name of the website stays as it is: its own blocks, and a block that shares a name with it (a wildcard host, the block without a host). So do the settings of its server and the TLS settings for its names. End it first (schild lock off WEBSITE, the maintenance mode in the dashboard), or leave these blocks as they are", strings.Join(gone, ", "))
	}
	return nil
}

// CheckNothingLocked refuses a config with sites schild does not know while one of the
// running websites is locked: the config may serve it without the lock.
func CheckNothingLocked(locked []string, running *modules.WebsitesOfConfig) error {
	var on []string
	for _, id := range locked {
		if _, ok := running.Website(id); ok {
			on = append(on, id)
		}
	}
	if len(on) == 0 {
		return nil
	}
	return fmt.Errorf("the access lock or the maintenance mode is on for %s, and schild cannot tell whether the new config still serves it that way. End it first (schild lock off WEBSITE, the maintenance mode in the dashboard), then reload", strings.Join(on, ", "))
}

// lockedAndGone returns the websites of locked that next would not serve as running does.
//
// Such a website has to be served by the same routes as before: everything
// in the config that can decide a request for one of its names stays as it
// is (routesServing). Comparing the Caddyfile block by block missed
// a way out in every review: the order Caddy gives the blocks, a path, a
// port, a branch without schild, the errors of a block.
func lockedAndGone(locked []string, running, next ServedConfig) ([]string, error) {
	var out []string
	for _, id := range locked {
		old, ok := running.Websites.Website(id)
		if !ok {
			continue // was not in force before either
		}
		if now, ok := next.Websites.Website(id); !ok || now.Protection != websites.Protected {
			out = append(out, id)
			continue
		}
		anyName := running.Websites.AnyHost(id)
		was, err := servedAs(running, old.Hosts, anyName)
		if err != nil {
			return nil, err
		}
		now, err := servedAs(next, old.Hosts, anyName)
		if err != nil {
			return nil, err
		}
		if !slices.EqualFunc(was, now, slices.Equal) {
			out = append(out, id)
		}
	}
	return out, nil
}

// servedAs is all in config that decides a request for a name one of hosts matches: the
// routes, and the blocks the websites of these names come from, because a handler schild
// without a website of its own looks the host up in them. The order of the websites decides
// a name that two wildcard hosts match equally well.
func servedAs(config ServedConfig, hosts []string, anyName bool) ([][]string, error) {
	routes, err := routesServing(config.JSON, hosts, anyName)
	if err != nil {
		return nil, err
	}
	return [][]string{routes, blocksServing(config.Websites.Blocks, hosts, anyName), websitesServing(config.Websites.Websites, hosts, anyName)}, nil
}
