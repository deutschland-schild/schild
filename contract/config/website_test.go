package config

import (
	"testing"

	"github.com/deutschland-schild/schild/contract/rules"
)

// D110 (contracts/website-scope.md sections 3 and 4): the state of a rule
// repository on a website.
func TestRuleStateOfAWebsite(t *testing.T) {
	s := &Site{
		Websites: map[string]Website{
			"a.example": {Rules: WebsiteRules{CRS: WebsiteRuleRepository{State: rules.StateDetect}, Crowdsec: WebsiteRuleRepository{State: rules.StateBlock}, Local: WebsiteRuleRepository{State: rules.StateBlock}}},
			"b.example": {Rules: WebsiteRules{CRS: WebsiteRuleRepository{State: rules.StateOff}}},
			"c.example": {},
		},
	}
	gateway := map[rules.Repository]rules.State{rules.RepoCRS: rules.StateBlock, rules.RepoCrowdsec: rules.StateOff, rules.RepoLocal: rules.StateDetect}
	for _, c := range []struct {
		website    string
		repository rules.Repository
		want       rules.State
		why        string
	}{
		{"a.example", rules.RepoCRS, rules.StateDetect, "the website sets it"},
		{"a.example", rules.RepoLocal, rules.StateBlock, "a website may be stricter than the gateway"},
		{"a.example", rules.RepoCrowdsec, rules.StateOff, "off for the gateway is off on every website"},
		{"b.example", rules.RepoCRS, rules.StateOff, "the website sets it"},
		{"b.example", rules.RepoLocal, rules.StateDetect, "a repository the website leaves open"},
		{"c.example", rules.RepoCRS, rules.StateBlock, "a website without a key"},
		{"d.example", rules.RepoCRS, rules.StateBlock, "a website without settings"},
		{"", rules.RepoCRS, rules.StateBlock, "a request without a website"},
		{"a.example", rules.Repository{}, rules.State{}, "no such repository"},
	} {
		if got := s.RuleState(c.website, c.repository, gateway[c.repository]); got != c.want {
			t.Errorf("%s on %q: %q, want %q (%s)", c.repository, c.website, got, c.want, c.why)
		}
	}
}
