package core

import (
	"errors"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// What the gateway and the module schild.waf do for each other.

const wafModule = "schild.waf"

// rulesOn names the settings of the rule repositories that are on.
func rulesOn(cfg *config.Site) (settings []string) {
	for _, id := range rules.Repositories {
		if cfg.Rules.State(id) != rules.StateOff {
			settings = append(settings, "rules."+id+".state")
		}
	}
	return settings
}

// CheckRulesModule refuses settings with a rule repository that is on in a
// build without the module that inspects the requests: they would pass
// uninspected. Every repository is on unless schild.yaml says otherwise.
func CheckRulesModule(cfg *config.Site, loaded map[string]modules.SchildServiceFactory) error {
	on := rulesOn(cfg)
	if loaded[wafModule] != nil || len(on) == 0 {
		return nil
	}
	return errors.New("rules are on (" + strings.Join(on, ", ") + "), and the module " + wafModule + " is not loaded, so no request would be inspected: " + LoadModule + ", or set these states to off")
}

// LoadModule is what to do when a setting needs a module that is not loaded.
const LoadModule = "build Caddy with github.com/deutschland-schild/schild/gateway/caddyplugin/standard, name the module if the Caddy config lists its modules"

// forWAF is what the gateway does for the module. TEMPORARY, see modules.ForWAF.
func (gw *Gateway) forWAF() modules.ForWAF {
	now := gw.opts.Now
	if now == nil {
		now = time.Now
	}
	return modules.ForWAF{Settings: gw, Mode: func() string { return gw.Gate.Settings().Mode }, Hits: gw.ruleHits,
		Websites: gw.protectedWebsites, OnLocal: gw.setConfigHash, ReloadShared: gw.reloadSharedRules, Now: now,
		Exceptions: func() (string, error) {
			gw.exceptionsMu.Lock()
			defer gw.exceptionsMu.Unlock()
			return renderRuleExceptions(gw.exceptions)
		}}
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
