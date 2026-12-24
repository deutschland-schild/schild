//go:build !release

package core_test

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// A temporary read error during activation must heal without another edit.
func TestGroupRetriesRuleActivation(t *testing.T) {
	a, b := pair(t)
	target := b.h.Gateway
	if !apptest.Module[*impl.WAFService](b.h).Composer.Config().CRS {
		t.Fatal("expected CRS on at startup")
	}
	db := apptest.DatabaseOf(target).DB()
	if _, err := db.Exec("ALTER TABLE rule_decisions RENAME TO unavailable_decisions"); err != nil {
		t.Fatal(err)
	}
	if _, err := apptest.Module[*impl.WAFService](a.h).SetState(t.Context(), rules.RepoCRS, rules.StateOff, false, ruleset.Actor{Kind: "dashboard"}); err != nil {
		t.Fatal(err)
	}
	b.h.WaitFor("settings arrived", func() bool { return apptest.Module[*impl.WAFService](b.h).State(rules.RepoCRS) == rules.StateOff })
	if !target.SharedRuleRetry(false) || !apptest.Module[*impl.WAFService](b.h).Composer.Config().CRS || testutil.ToFloat64(apptest.MetricsOf(target).BaselineProtection) != 1 {
		t.Fatal("expected a pending retry with the previous rules still active")
	}
	if _, err := db.Exec("ALTER TABLE unavailable_decisions RENAME TO rule_decisions"); err != nil {
		t.Fatal(err)
	}
	target.SharedRuleRetry(true)
	b.h.WaitFor("running rules caught up without a new edit", func() bool {
		return !target.SharedRuleRetry(false) && !apptest.Module[*impl.WAFService](b.h).Composer.Config().CRS && testutil.ToFloat64(apptest.MetricsOf(target).BaselineProtection) == 0
	})
}
