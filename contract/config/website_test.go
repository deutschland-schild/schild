package config

import "testing"

// D110 (contracts/website-scope.md sections 3 and 4): the state of a rule
// repository on a website.
func TestRuleStateOfAWebsite(t *testing.T) {
	s := &Site{
		Rules: Rules{CRS: CRS{State: "block"}, Crowdsec: CrowdsecRules{State: "off"}, Local: LocalRules{State: "detect"}},
		Websites: map[string]Website{
			"a.example": {Rules: WebsiteRules{CRS: WebsiteRuleRepository{State: "detect"}, Crowdsec: WebsiteRuleRepository{State: "block"}, Local: WebsiteRuleRepository{State: "block"}}},
			"b.example": {Rules: WebsiteRules{CRS: WebsiteRuleRepository{State: "off"}}},
			"c.example": {},
		},
	}
	for _, c := range []struct{ website, repository, want, why string }{
		{"a.example", "crs", "detect", "the website sets it"},
		{"a.example", "local", "block", "a website may be stricter than the gateway"},
		{"a.example", "crowdsec", "off", "off for the gateway is off on every website"},
		{"b.example", "crs", "off", "the website sets it"},
		{"b.example", "local", "detect", "a repository the website leaves open"},
		{"c.example", "crs", "block", "a website without a key"},
		{"d.example", "crs", "block", "a website without settings"},
		{"", "crs", "block", "a request without a website"},
		{"a.example", "other", "", "no such repository"},
	} {
		if got := s.RuleState(c.website, c.repository); got != c.want {
			t.Errorf("%s on %q: %q, want %q (%s)", c.repository, c.website, got, c.want, c.why)
		}
	}
}
