package core

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
)

// What the gateway does for the module schild.behaviour, and without it.

const (
	behaviourModule = "schild.behaviour"
	// websiteBlocksKey is the key of the blocks for one website in schild.db, as
	// the module stores them. The core knows it for the same reason as the locks.
	websiteBlocksKey = "website_blocks_v1"
)

// behaviourPart is the key of the module in the settings overlay. Only the module knows
// what lies below it.
const behaviourPart = "behaviour"

var errNoBehaviour = errors.New("the module " + behaviourModule + " is not loaded, so nothing would apply behaviour rules or rate limits: " + LoadModule)

// storedBehaviour is what people changed in the settings of the module. Called with gw.mu
// held, or before anything else runs.
func (gw *Gateway) storedBehaviour() behaviour.StoredSettings {
	return storedBehaviourOf(gw.overlay, gw.dashLimits)
}

func storedBehaviourOf(ov map[string]any, dash []config.RateLimit) behaviour.StoredSettings {
	stored := behaviour.StoredSettings{RateLimits: dash}
	if change, ok := ov[behaviourPart]; ok {
		stored.Change, _ = json.Marshal(change) // it was JSON before
	}
	return stored
}

// behaviour is the module as the core asks it for its settings, nil without it.
func (l LoadedModules) behaviour() behaviour.MergesSettings {
	m, _ := l.Factories[behaviourModule].(behaviour.MergesSettings)
	return m
}

func (set *moduleSet) behaviour() behaviour.MergesSettings {
	m, _ := set.gate.Behaviour.(behaviour.MergesSettings)
	return m
}

// behaviourOfFile is the module with its settings in the config at path, for a command that
// runs next to the gateway; nil in a build without it.
func behaviourOfFile(path string) (behaviour.MergesSettings, error) {
	m := LoadedModules{Factories: caddymodule.Modules()}.behaviour()
	if m == nil {
		return nil, nil
	}
	if err := config_file.ModuleSettings(path, strings.TrimPrefix(behaviourModule, "schild."), m); err != nil {
		return nil, err
	}
	return m, nil
}

// checkStored asks m whether stored fits its settings. Without the module nothing says so.
func checkStored(m behaviour.MergesSettings, stored behaviour.StoredSettings) error {
	if m == nil {
		return nil
	}
	_, err := m.MergeSettings(stored)
	return err
}

// checkBehaviourChange refuses a change that does not fit the settings of the module, or that
// switches something on without it.
func (gw *Gateway) checkBehaviourChange(stored behaviour.StoredSettings) error {
	set := gw.modules.Load()
	if set == nil {
		// The start: a build without the module is refused by checkModules, not here,
		// where the stored settings would only be left out.
		return checkStored(gw.opts.Modules.behaviour(), stored)
	}
	if m := set.behaviour(); m != nil {
		return checkStored(m, stored)
	}
	return checkNothingSwitchedOn(stored)
}

// behaviourInForce are the settings the module applies, nil without it. Called as
// storedBehaviour.
func (gw *Gateway) behaviourInForce() *behaviour.SettingsInForce {
	set := gw.modules.Load()
	if set == nil || set.behaviour() == nil {
		return nil
	}
	s, err := set.behaviour().MergeSettings(gw.storedBehaviour())
	if err != nil {
		return nil // not possible: every change was checked before it was stored
	}
	return &s
}

// switchedOn names what people changed to another mode than off.
func switchedOn(stored behaviour.StoredSettings) (settings []string) {
	add := func(setting, mode string) {
		if mode != "" && mode != config.BehaviourOff { // off is the same word for a detector
			settings = append(settings, setting)
		}
	}
	type withMode struct {
		Mode string `json:"mode"`
	}
	var change struct {
		PresetLimitModes map[string]string   `json:"preset_limit_modes"`
		Scenarios        map[string]withMode `json:"scenarios"`
		Distributed      struct {
			Detectors map[string]withMode `json:"detectors"`
		} `json:"distributed"`
	}
	if len(stored.Change) > 0 && json.Unmarshal(stored.Change, &change) != nil {
		return []string{"behaviour"} // not readable, so nobody can say that it is off
	}
	for id, s := range change.Scenarios {
		add("behaviour.scenarios."+id+".mode", s.Mode)
	}
	for id, mode := range change.PresetLimitModes {
		add("behaviour.preset_limit_modes."+id, mode)
	}
	for _, l := range stored.RateLimits {
		add("behaviour.rate_limits "+l.ID, cmp.Or(l.Mode, config.BehaviourObserve))
	}
	for id, d := range change.Distributed.Detectors {
		add("behaviour.distributed.detectors."+id+".mode", d.Mode)
	}
	slices.Sort(settings)
	return settings
}

// checkNothingSwitchedOn refuses rules or rate limits that people switched on, for a config
// without the module that applies them.
func checkNothingSwitchedOn(stored behaviour.StoredSettings) error {
	on := switchedOn(stored)
	if len(on) == 0 {
		return nil
	}
	return errors.New("behaviour rules or rate limits were switched on in the dashboard (" + strings.Join(on, ", ") + "), and the module " + behaviourModule + " is not loaded, so nothing would apply them: " + LoadModule + ", or set these to off with a build that has the module")
}

// CheckBehaviourModule refuses to run without the module by mistake: its rules and rate limits
// are on by default. Only a config that lists the modules to run can leave it out.
func CheckBehaviourModule(loaded LoadedModules) error {
	if loaded.Listed || loaded.Factories[behaviourModule] != nil {
		return nil
	}
	return errors.New("this build of Caddy has no module " + behaviourModule + ", so nothing would apply the behaviour rules and rate limits, which are on by default: " + LoadModule + ", or list the modules to run in the Caddy config (apps.schild.modules) to run without it")
}

// checkBehaviourModule also looks at what is stored: people switched it on, so leaving the
// module out of the list does not switch it off.
func (gw *Gateway) checkBehaviourModule(loaded LoadedModules) error {
	if err := CheckBehaviourModule(loaded); err != nil || loaded.Factories[behaviourModule] != nil {
		return err
	}
	gw.mu.Lock()
	defer gw.mu.Unlock()
	return checkNothingSwitchedOn(gw.storedBehaviour())
}

// checkWebsiteBlocks refuses to start a gateway that has blocks for a website
// stored and no module that enforces them.
func (gw *Gateway) checkWebsiteBlocks(ctx context.Context, from map[string]modules.SchildServiceFactory) error {
	if from[behaviourModule] != nil {
		return nil
	}
	raw, err := gw.Store.Get(ctx, websiteBlocksKey)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("website blocks: %w", err)
	}
	if len(raw) == 0 {
		return nil
	}
	var list []behaviour.WebsiteBlock
	if err := json.Unmarshal(raw, &list); err != nil {
		return fmt.Errorf("website blocks: %w", err)
	}
	var blocked []string
	for _, b := range list {
		if !b.Expired(time.Now()) {
			blocked = append(blocked, b.Website)
		}
	}
	if len(blocked) == 0 {
		return nil
	}
	slices.Sort(blocked)
	return fmt.Errorf("addresses are blocked by hand for %s, and the module %s is not loaded, so nothing would stop them: %s, or remove the blocks with a build that has the module", strings.Join(slices.Compact(blocked), ", "), behaviourModule, LoadModule)
}
