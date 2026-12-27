//go:build !release

package test

import (
	"testing"

	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/feature/waf/ruleset"
	"github.com/deutschland-schild/schild/gateway/feature/waf/waftest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// A temporary read error during activation must heal without another edit.
func TestGroupRetriesRuleActivation(t *testing.T) {
	a, b := group_of_gateways.Pair(t)
	target := b.H.Gateway
	if !b.H.Module[*waftest.WAFService]().Composer.Config().CRS {
		t.Fatal("expected CRS on at startup")
	}
	db := apptest.DatabaseOf(target).DB()
	if _, err := db.Exec("ALTER TABLE rule_decisions RENAME TO unavailable_decisions"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.H.Module[*waftest.WAFService]().SetEnforcementMode(t.Context(), rules.RepoCRS, rules.EnforcementOff, false, ruleset.Actor{Kind: author.Dashboard}); err != nil {
		t.Fatal(err)
	}
	b.H.WaitFor("settings arrived", func() bool {
		return b.H.Module[*waftest.WAFService]().EnforcementMode(rules.RepoCRS) == rules.EnforcementOff
	})
	// The state is in force before the rules are built with it.
	b.H.WaitFor("the build failed and has a retry pending", func() bool { return apptest.SharedRuleRetry(target, false) })
	if !b.H.Module[*waftest.WAFService]().Composer.Config().CRS || testutil.ToFloat64(apptest.MetricsOf(target).BaselineProtection) != 1 {
		t.Fatal("expected the previous rules still active")
	}
	if _, err := db.Exec("ALTER TABLE unavailable_decisions RENAME TO rule_decisions"); err != nil {
		t.Fatal(err)
	}
	apptest.SharedRuleRetry(target, true)
	b.H.WaitFor("running rules caught up without a new edit", func() bool {
		return !apptest.SharedRuleRetry(target, false) && !b.H.Module[*waftest.WAFService]().Composer.Config().CRS && testutil.ToFloat64(apptest.MetricsOf(target).BaselineProtection) == 0
	})
}
