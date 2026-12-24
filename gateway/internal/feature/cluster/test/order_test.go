//go:build !release

package test

import (
	"slices"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
)

// A node takes what the group shares in this order at its first sync: settings
// before what rests on them. The values of the modules stand in the middle, by the
// id of their module.
func TestOrderOfTheFirstSync(t *testing.T) {
	want := []string{
		"settings/behaviour_rate_limits_v1",
		"settings/behaviour_runtime_config_v1",
		"settings/waf_runtime_config_v1",
		"settings/rules_state_by_v1",
		"settings/retention_runtime_config_v1",
		"settings/access_protections_v1",
		"settings/website_allowlist_v1",
		"settings/website_blocks_v1",
		"settings/crawler_policies_v1",
		"settings/human_check_v1",
		"settings/rule_exceptions_v3",
		"settings/host_accepted",
		"settings/agent_pseudonym_key_v1",
		"access/allowlist",
		"access/ip_exceptions",
		"access/rule_decisions",
		"logins/users",
		"logins/sessions",
		"logins/agent_tokens",
	}
	if got := group_of_gateways.StateAlone(apptest.New(t, apptest.Options{}).Gateway).SharedThingOrder(); !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	// Without the modules (but behaviour, which NeededModules names) their values are
	// keys of the store like any other. The tables stay shared.
	ofOtherModules := []string{
		"settings/access_protections_v1",
		"settings/website_allowlist_v1",
		"settings/website_blocks_v1",
		"settings/crawler_policies_v1",
		"settings/human_check_v1",
		"settings/host_accepted",
	}
	alone := slices.DeleteFunc(slices.Clone(want), func(id string) bool { return slices.Contains(ofOtherModules, id) })
	if got := group_of_gateways.StateAlone(apptest.New(t, apptest.Options{CoreOnly: true}).Gateway).SharedThingOrder(); !slices.Equal(got, alone) {
		t.Errorf("without the modules\ngot  %q\nwant %q", got, alone)
	}
}
