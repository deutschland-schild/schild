package core

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// What the gateway and the module schild.waf do for each other.

const wafModule = "schild.waf"

// CheckRulesModule refuses to run without the module by mistake: nothing would inspect the
// requests, and its rules are on by default. Only a config that lists the modules to run
// can leave it out.
func CheckRulesModule(loaded LoadedModules) error {
	if loaded.Listed || loaded.Factories[wafModule] != nil {
		return nil
	}
	return errors.New("this build of Caddy has no module " + wafModule + ", so no request would be inspected: " + LoadModule + ", or list the modules to run in the Caddy config (apps.schild.modules) to run without it")
}

// LoadModule is what to do when a setting needs a module that is not loaded.
const LoadModule = "build Caddy with github.com/deutschland-schild/schild/gateway/caddyplugin/standard, name the module if the Caddy config lists its modules"

// forWAF is what the gateway does for the module. TEMPORARY, see modules.ForWAF.
func (gw *Gateway) forWAF() modules.ForWAF {
	now := gw.opts.Now
	if now == nil {
		now = time.Now
	}
	return modules.ForWAF{Config: gw.Config, SettingsChanged: gw.rulesChanged, Mode: func() string { return gw.Gate.Settings().Mode }, Hits: gw.ruleHits,
		Websites: gw.protectedWebsites, OnLocal: gw.setConfigHash, ReloadShared: gw.reloadSharedRules, Now: now,
		Exceptions: func() (string, error) {
			gw.exceptionsMu.Lock()
			defer gw.exceptionsMu.Unlock()
			return renderRuleExceptions(gw.exceptions)
		}}
}

// checkRulesModule also looks at what is stored: people switched it on, so leaving the
// module out of the list does not switch it off.
func (gw *Gateway) checkRulesModule(ctx context.Context, loaded LoadedModules) error {
	if err := CheckRulesModule(loaded); err != nil || loaded.Factories[wafModule] != nil {
		return err
	}
	stored, _, err := waf.StoredRuntimeConfig(ctx, gw.Store)
	if err != nil {
		return err
	}
	if on := waf.SwitchedOn(stored); len(on) > 0 {
		var names []string
		for _, repository := range on {
			names = append(names, repository.String())
		}
		return errors.New("rules are on in the settings made in the dashboard (" + strings.Join(names, ", ") + "), and the module " + wafModule + " is not loaded, so no request would be inspected: " + LoadModule)
	}
	return nil
}

// rulesWithoutModule are the values of schild.db that the module shares with the group, for
// a build without it: its state would differ from that of its group otherwise. When the
// group switches a rule repository on, the gate refuses the requests, because nothing here
// inspects them.
func (gw *Gateway) rulesWithoutModule() []group.SharedValue {
	if gw.rules() != nil {
		return nil
	}
	take := func(ctx context.Context, old, shared []byte) error {
		if err := gw.Store.Swap(ctx, waf.RuntimeConfigKey, old, shared); err != nil {
			return err
		}
		gw.rulesOn.Store(len(waf.SwitchedOn(shared)) > 0)
		return nil
	}
	return []group.SharedValue{{Key: waf.RuntimeConfigKey, Depth: 2, Take: take}, {Key: waf.RuleOwnersKey, Depth: 1}}
}

// rulesChanged notes the settings the module has now for the annotations of the charts.
func (gw *Gateway) rulesChanged(ctx context.Context) {
	gw.mu.Lock()
	defer gw.mu.Unlock()
	cfg := gw.Config()
	gw.logConfigChange(ctx, time.Now().UTC(), cfg.Mode, cfg)
}

// rules is the module that inspects the requests, nil in a build without it.
func (gw *Gateway) rules() waf.Rules {
	if set := gw.modules.Load(); set != nil {
		return set.rules
	}
	return nil // not wired yet
}

// buildExceptions puts rule exceptions into the rules that run. Without the
// module there are none, and the exceptions are only stored.
func (gw *Gateway) buildExceptions(text string) error {
	if r := gw.rules(); r != nil {
		return r.SetExceptions(text)
	}
	return nil
}
