package caddy_config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
)

// RunningConfig is the Caddyfile this gateway runs with.
type RunningConfig struct {
	mu  sync.Mutex
	cur InForce
}

// InForce is what runs at one moment.
type InForce struct {
	JSON    []byte // the config Caddy runs; nil before the start and from the stop on
	Storage string
	// Text is the Caddyfile of the operator, Additional the config that was
	// put behind it.
	Text       []byte
	Additional string
	SHA        string // SHA-256 of both, hex
}

// Now is what runs now.
func (r *RunningConfig) Now() InForce {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cur
}

// Set: Caddy runs n.
func (r *RunningConfig) Set(n *CheckedCaddyfile) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cur = InForce{JSON: n.Ingress.JSON, Storage: n.Ingress.StorageRoot, Text: n.Text, Additional: n.Additional, SHA: textSHA(WithAdditionalCaddyfile(n.Text, n.Additional))}
}

// Stop refuses every later load.
func (r *RunningConfig) Stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cur.JSON = nil
}

func textSHA(text []byte) string {
	h := sha256.Sum256(text)
	return hex.EncodeToString(h[:])
}

// CheckSameStorage refuses a config with another certificate storage.
func (running InForce) CheckSameStorage(ing *Ingress) error {
	if ing.StorageRoot == running.Storage {
		return nil
	}
	return fmt.Errorf("the certificate storage changes from %s to %s, that needs a restart", running.Storage, ing.StorageRoot)
}

// CheckSameListeners refuses a config that listens elsewhere than the running one.
func (running InForce) CheckSameListeners(next []byte) error {
	old, err := ListenAddresses(running.JSON)
	if err != nil {
		return err
	}
	now, err := ListenAddresses(next)
	if err != nil {
		return err
	}
	if slices.Equal(old, now) {
		return nil
	}
	return fmt.Errorf("the listen addresses change from %s to %s, that needs a restart", strings.Join(old, ", "), strings.Join(now, ", "))
}

// CheckLockedWebsites refuses a config that takes a website of locked out of how it is
// served. These are the ids of the websites with an access lock or a maintenance mode.
// cur are the websites that run.
func (running InForce) CheckLockedWebsites(locked []string, cur *sites.View, next *CheckedCaddyfile) error {
	gone, err := running.lockedAndGone(locked, cur, next.View, next.Ingress.JSON)
	if err != nil {
		return err
	}
	if len(gone) > 0 {
		return fmt.Errorf("the access lock or the maintenance mode is on for %s, and the new Caddyfile changes how its names are served. While it is on, every block that serves a name of the website stays as it is: its own blocks, and a block that shares a name with it (a wildcard host, the block without a host). So do the settings of its server and the TLS settings for its names. End it first (schild lock off WEBSITE, the maintenance mode in the dashboard), or leave these blocks as they are", strings.Join(gone, ", "))
	}
	return nil
}

// lockedAndGone returns the websites of locked that next would not serve as cur does.
// nextJSON is the config of next, with the websites bound.
//
// Such a website has to be served by the same routes as before: everything
// in the config that can decide a request for one of its names stays as it
// is (RoutesServing). Comparing the Caddyfile block by block missed
// a way out in every review: the order Caddy gives the blocks, a path, a
// port, a branch without schild, the errors of a block.
func (running InForce) lockedAndGone(locked []string, cur, next *sites.View, nextJSON []byte) ([]string, error) {
	var out []string
	for _, id := range locked {
		old, ok := cur.Website(id)
		if !ok {
			continue // was not in force before either
		}
		if now, ok := next.Website(id); !ok || now.Protection != websites.Protected {
			out = append(out, id)
			continue
		}
		anyName := cur.ID("") == id
		was, err := RoutesServing(running.JSON, old.Hosts, anyName)
		if err != nil {
			return nil, err
		}
		now, err := RoutesServing(nextJSON, old.Hosts, anyName)
		if err != nil {
			return nil, err
		}
		// The routes, and the blocks the websites of these names come
		// from: a schild handler without a website of its own looks the
		// Host up in them.
		// The order of the websites decides a name that two wildcard hosts
		// match equally well.
		if !slices.Equal(was, now) ||
			!slices.Equal(BlocksServing(cur.Blocks, old.Hosts, anyName), BlocksServing(next.Blocks, old.Hosts, anyName)) ||
			!slices.Equal(WebsitesServing(cur.Websites(), old.Hosts, anyName), WebsitesServing(next.Websites(), old.Hosts, anyName)) {
			out = append(out, id)
		}
	}
	return out, nil
}
