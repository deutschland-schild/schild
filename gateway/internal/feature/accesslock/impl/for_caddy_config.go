package impl

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock/impl/served_routes"
)

// CheckCaddyConfig refuses a reload that changes how a locked website is served. Behind
// upstream.url no reload takes the one website out of the lock. The factory calls it, because
// no service exists while a config is checked.
func CheckCaddyConfig(next, running []byte, of modules.CaddyConfigFor) error {
	if running == nil || !of.Site.CaddyIngress() || of.Websites == nil {
		return nil
	}
	locked, err := storedLocks(of.DataDir)
	if err != nil {
		return err
	}
	gone, err := lockedAndGone(locked, served_routes.ServedConfig{JSON: running, Websites: of.RunningWebsites}, served_routes.ServedConfig{JSON: next, Websites: of.Websites})
	if err != nil {
		return err
	}
	if len(gone) > 0 {
		return fmt.Errorf("the access lock or the maintenance mode is on for %s, and the new Caddyfile changes how its names are served. While it is on, every block that serves a name of the website stays as it is: its own blocks, and a block that shares a name with it (a wildcard host, the block without a host). So do the settings of its server and the TLS settings for its names. End it first (schild lock off WEBSITE, the maintenance mode in the dashboard), or leave these blocks as they are", strings.Join(gone, ", "))
	}
	return nil
}

// CheckUnknownSites refuses a config with sites schild does not know while one of the
// running websites is locked: the config may serve it without the lock.
func CheckUnknownSites(of modules.CaddyConfigFor) error {
	locked, err := storedLocks(of.DataDir)
	if err != nil {
		return err
	}
	var on []string
	for _, id := range locked {
		if _, ok := of.RunningWebsites.Website(id); ok {
			on = append(on, id)
		}
	}
	if len(on) == 0 {
		return nil
	}
	return fmt.Errorf("the access lock or the maintenance mode is on for %s, and schild cannot tell whether the new config still serves it that way. End it first (schild lock off WEBSITE, the maintenance mode in the dashboard), then reload", strings.Join(on, ", "))
}

func storedLocks(dataDir string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return storedLockedWebsites(ctx, dataDir)
}

// lockedAndGone returns the websites of locked that next would not serve as running does.
// These are the ids of the websites with an access lock or a maintenance mode.
//
// Such a website has to be served by the same routes as before: everything
// in the config that can decide a request for one of its names stays as it
// is (served_routes). Comparing the Caddyfile block by block missed
// a way out in every review: the order Caddy gives the blocks, a path, a
// port, a branch without schild, the errors of a block.
func lockedAndGone(locked []string, running, next served_routes.ServedConfig) ([]string, error) {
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
		was, err := running.DecidingFor(old.Hosts, anyName)
		if err != nil {
			return nil, err
		}
		now, err := next.DecidingFor(old.Hosts, anyName)
		if err != nil {
			return nil, err
		}
		if !slices.EqualFunc(was, now, slices.Equal) {
			out = append(out, id)
		}
	}
	return out, nil
}
