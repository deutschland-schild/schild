package core

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// What the gateway and the module schild.waf do for each other.

// forWAF is what the gateway does for the module. TEMPORARY, see modules.ForWAF.
func (gw *Gateway) forWAF() modules.ForWAF {
	return modules.ForWAF{OnLocal: gw.setConfigHash}
}

// rulesWithoutModule are the values of schild.db that the module shares with the group, for
// a build without it: its state would differ from that of its group otherwise. When the
// group switches a rule repository on, the gate refuses the requests, because nothing here
// inspects them.
func (gw *Gateway) rulesWithoutModule() []modules.ValueForGroup {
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
	return []modules.ValueForGroup{{Key: waf.RuntimeConfigKey, Depth: 2, Take: take}, {Key: waf.RuleOwnersKey, Depth: 1},
		{Key: waf.RuleExceptionsKey, NameItem: waf.NameExceptionGrant}}
}

// rules is the module that inspects the requests, nil in a build without it.
func (gw *Gateway) rules() waf.Rules {
	if set := gw.modules.Load(); set != nil {
		return set.rules
	}
	return nil // not wired yet
}
