package caddy_config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"sync"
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
	// Text is the Caddyfile of the operator, SiteBlocksOfModules what was put behind it.
	Text                []byte
	SiteBlocksOfModules SiteBlocksOfModules
	SHA                 string // SHA-256 of both, hex
	SitesDigest         string // of JSON, for a comparison with other gateways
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
	r.cur = InForce{JSON: n.Ingress.JSON, Storage: n.Ingress.StorageRoot, Text: n.Text, SiteBlocksOfModules: n.SiteBlocksOfModules, SHA: textSHA(n.SiteBlocksOfModules.Behind(n.Text)),
		SitesDigest: sitesDigest(n.Ingress.JSON)}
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
