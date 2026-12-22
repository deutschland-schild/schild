package app

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/deutschland-schild/schild/contract/config"
)

// liveKeys are the keys of schild.yaml a running gateway takes over at a
// reload, each with everything below it. All other keys are read when the
// state is built, so a reload that changes one is refused (CheckSite).
//
// TEMPORARY: the list, startOnlyChanges and StartOnlyError go in phase 4 of
// RFC-0153, when every module checks and applies its own settings. Each
// module that can do so shortens the list of refused keys until none is left.
//
// listen.proxy and upstream are the config of Caddy, which the reload
// replaces. mode means nothing any more (ADR-0004).
var liveKeys = []string{
	"allowlist",
	"audit.keep_days",
	"behaviour",
	"listen.proxy",
	"mode",
	"retention.max_size_mb",
	"retention.summaries_days",
	"upstream.timeout_ms",
	"upstream.url",
	"waiting_page",
}

// StartOnlyError refuses a reload that changes settings only a start reads.
type StartOnlyError struct {
	Keys []string // sorted, e.g. "ingress.trusted_proxies"
}

func (e *StartOnlyError) Error() string {
	return "a reload cannot change " + strings.Join(e.Keys, ", ") + " yet: restart schild to apply it, or take the change back"
}

// SiteChange is a checked schild.yaml that can take the place of the one a
// running gateway has.
type SiteChange struct {
	a    *App
	base map[string]any
}

// CheckSite checks whether the schild.yaml body, read from path, can take
// the place of the running one. It changes nothing.
func (a *App) CheckSite(path string, body []byte) (*SiteChange, error) {
	next, base, err := loadConfig(path, body)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	cur, err := mergeConfig(a.base, nil, nil)
	if err != nil {
		return nil, err
	}
	keys, err := startOnlyChanges(cur, next)
	if err != nil {
		return nil, err
	}
	if len(keys) > 0 {
		return nil, &StartOnlyError{Keys: keys}
	}
	if _, err := mergeConfig(base, a.overlay, a.dashLimits); err != nil {
		return nil, fmt.Errorf("%s does not fit the settings made in the dashboard: %w", path, err)
	}
	return &SiteChange{a: a, base: base}, nil
}

// Apply puts the change in force. Settings made in the dashboard stay.
func (c *SiteChange) Apply(ctx context.Context) error {
	a := c.a
	a.mu.Lock()
	defer a.mu.Unlock()
	next, err := mergeConfig(c.base, a.overlay, a.dashLimits)
	if err != nil {
		return err
	}
	prev := a.Config()
	a.base = c.base
	if reflect.DeepEqual(prev, next) {
		return nil
	}
	a.cfg.Store(next)
	a.applyRuntime(ctx, prev, next)
	if err := a.ReloadAllow(ctx); err != nil {
		// The matcher still has the entries before. No version is stored
		// under -1, so the loop allowlist-reload reads them again.
		a.allowVersion.Store(-1)
		a.log.Error("allowlist not read after the reload, schild tries again", "err", err)
	}
	return nil
}

// startOnlyChanges lists the keys that differ between two files and that no
// reload applies, sorted. Both are parsed, so a default written out is no
// change.
func startOnlyChanges(cur, next *config.Site) ([]string, error) {
	var m [2]map[string]any
	for i, c := range []*config.Site{cur, next} {
		b, err := json.Marshal(c)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &m[i]); err != nil {
			return nil, err
		}
	}
	var keys []string
	diffKeys("", m[0], m[1], &keys)
	sort.Strings(keys)
	return keys, nil
}

func diffKeys(prefix string, cur, next map[string]any, out *[]string) {
	seen := map[string]bool{}
	for _, m := range []map[string]any{cur, next} {
		for k := range m {
			if seen[k] {
				continue
			}
			seen[k] = true
			key := prefix + k
			if isLive(key) || reflect.DeepEqual(cur[k], next[k]) {
				continue
			}
			c, cok := cur[k].(map[string]any)
			n, nok := next[k].(map[string]any)
			if cok && nok {
				diffKeys(key+".", c, n, out)
				continue
			}
			*out = append(*out, key)
		}
	}
}

func isLive(key string) bool {
	for _, l := range liveKeys {
		if key == l || strings.HasPrefix(key, l+".") {
			return true
		}
	}
	return false
}
