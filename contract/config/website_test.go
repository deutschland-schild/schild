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
	gateway := map[string]rules.State{"crs": rules.StateBlock, "crowdsec": rules.StateOff, "local": rules.StateDetect}
	for _, c := range []struct {
		website, repository string
		want                rules.State
		why                 string
	}{
		{"a.example", "crs", rules.StateDetect, "the website sets it"},
		{"a.example", "local", rules.StateBlock, "a website may be stricter than the gateway"},
		{"a.example", "crowdsec", rules.StateOff, "off for the gateway is off on every website"},
		{"b.example", "crs", rules.StateOff, "the website sets it"},
		{"b.example", "local", rules.StateDetect, "a repository the website leaves open"},
		{"c.example", "crs", rules.StateBlock, "a website without a key"},
		{"d.example", "crs", rules.StateBlock, "a website without settings"},
		{"", "crs", rules.StateBlock, "a request without a website"},
		{"a.example", "other", rules.State{}, "no such repository"},
	} {
		if got := s.RuleState(c.website, c.repository, gateway[c.repository]); got != c.want {
			t.Errorf("%s on %q: %q, want %q (%s)", c.repository, c.website, got, c.want, c.why)
		}
	}
}
