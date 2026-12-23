package core

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// What the gateway and the module schild.waf do for each other.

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
