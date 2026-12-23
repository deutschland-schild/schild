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
	// behaviourChangesKey and behaviourLimitsKey have what people changed in the
	// settings of the module, known here for the same reason.
	behaviourChangesKey = "behaviour_runtime_config_v1"
	behaviourLimitsKey  = "behaviour_rate_limits_v1"
)

// behaviour is the module of the config as the core asks it for its settings, nil without
// it.
func (set *moduleSet) behaviour() behaviour.KeepsSettings {
	m, _ := set.gate.Behaviour.(behaviour.KeepsSettings)
	return m
}

// behaviourInForce are the settings the module applies, nil without it.
func (gw *Gateway) behaviourInForce() *behaviour.SettingsInForce {
	set := gw.modules.Load()
	if set == nil || set.behaviour() == nil {
		return nil
	}
	s := set.behaviour().Settings()
	return &s
}

// droppedOfBehaviour asks the module, with its settings in the config at path, for a command
// that runs next to the gateway. A build without it has nothing to say.
func droppedOfBehaviour(ctx context.Context, st *store.Store, path string) ([]string, error) {
	m, _ := caddymodule.Modules()[behaviourModule].(behaviour.ReadsStoredSettings)
	if m == nil {
		return nil, nil
	}
	if err := config_file.ModuleSettings(path, strings.TrimPrefix(behaviourModule, "schild."), m); err != nil {
		return nil, err
	}
	return m.DroppedSettings(ctx, st), nil
}

// switchedOn names what people changed to another mode than off.
func switchedOn(changes []byte, limits []config.RateLimit) (settings []string) {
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
	if len(changes) > 0 && json.Unmarshal(changes, &change) != nil {
		return []string{"behaviour"} // not readable, so nobody can say that it is off
	}
	for id, s := range change.Scenarios {
		add("behaviour.scenarios."+id+".mode", s.Mode)
	}
	for id, mode := range change.PresetLimitModes {
		add("behaviour.preset_limit_modes."+id, mode)
	}
	for _, l := range limits {
		add("behaviour.rate_limits "+l.ID, cmp.Or(l.Mode, config.BehaviourObserve))
	}
	for id, d := range change.Distributed.Detectors {
		add("behaviour.distributed.detectors."+id+".mode", d.Mode)
	}
	slices.Sort(settings)
	return settings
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
func (gw *Gateway) checkBehaviourModule(ctx context.Context, loaded LoadedModules) error {
	if err := CheckBehaviourModule(loaded); err != nil || loaded.Factories[behaviourModule] != nil {
		return err
	}
	changes, err := gw.Store.Get(ctx, behaviourChangesKey)
	if errors.Is(err, store.ErrNotFound) {
		// Of a version before the module kept them; it takes them over at its first start.
		var overlay struct {
			Behaviour json.RawMessage `json:"behaviour"`
		}
		if changes, err = gw.Store.Get(ctx, overlayKey); err == nil {
			err = json.Unmarshal(changes, &overlay)
		}
		changes = overlay.Behaviour
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("behaviour settings: %w", err)
	}
	var limits []config.RateLimit
	raw, err := gw.Store.Get(ctx, behaviourLimitsKey)
	if err == nil {
		err = json.Unmarshal(raw, &limits)
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("rate limits of the dashboard: %w", err)
	}
	if on := switchedOn(changes, limits); len(on) > 0 {
		return errors.New("behaviour rules or rate limits were switched on in the dashboard (" + strings.Join(on, ", ") + "), and the module " + behaviourModule + " is not loaded, so nothing would apply them: " + LoadModule + ", or set these to off with a build that has the module")
	}
	return nil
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
