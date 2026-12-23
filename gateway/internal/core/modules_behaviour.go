package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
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

// behaviourOn names the settings of the scenarios, the rate limits and the
// detectors of distributed attacks that are on. An empty mode is not off.
func behaviourOn(b *config.Behaviour) (settings []string) {
	add := func(setting, mode, off string) {
		if mode != off {
			settings = append(settings, setting)
		}
	}
	for _, id := range config.ScenarioIDs {
		add("behaviour.scenarios."+id+".mode", b.Scenarios.Get(id).Mode, config.BehaviourOff)
	}
	add("behaviour.preset_limits", b.PresetLimits, config.BehaviourOff)
	for id, mode := range b.PresetLimitModes {
		add("behaviour.preset_limit_modes."+id, mode, config.BehaviourOff)
	}
	for _, l := range b.RateLimits {
		add("behaviour.rate_limits "+l.ID, l.Mode, config.BehaviourOff)
	}
	for _, id := range config.DetectorIDs {
		add("behaviour.distributed.detectors."+id+".mode", b.Distributed.Detectors.Get(id).Mode, config.DistributedOff)
	}
	slices.Sort(settings)
	return settings
}

// CheckBehaviourModule refuses settings with behaviour rules or rate limits in a
// build without the module that applies them. All are on unless schild.yaml says
// otherwise.
func CheckBehaviourModule(cfg *config.Site, loaded map[string]modules.SchildServiceFactory) error {
	return checkBehaviour(cfg, loaded[behaviourModule] != nil)
}

func checkBehaviour(cfg *config.Site, loaded bool) error {
	on := behaviourOn(&cfg.Behaviour)
	if loaded || len(on) == 0 {
		return nil
	}
	return errors.New("behaviour rules or rate limits are on (" + strings.Join(on, ", ") + "), and the module " + behaviourModule + " is not loaded, so nothing would apply them: " + LoadModule + ", or set these to off")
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
