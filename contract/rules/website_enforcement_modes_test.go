package rules

import "testing"

// contracts/website-scope.md sections 3 and 4: the mode of a rule repository on a website.
func TestEnforcementModeOfAWebsite(t *testing.T) {
	strict := WebsiteEnforcementModes{CRS: EnforcementDetect, Crowdsec: EnforcementBlock, Local: EnforcementBlock}
	gateway := map[Repository]EnforcementMode{RepoCRS: EnforcementBlock, RepoCrowdsec: EnforcementOff, RepoLocal: EnforcementDetect}
	for _, c := range []struct {
		website    WebsiteEnforcementModes
		repository Repository
		want       EnforcementMode
		why        string
	}{
		{strict, RepoCRS, EnforcementDetect, "the website sets it"},
		{strict, RepoLocal, EnforcementBlock, "a website may be stricter than the gateway"},
		{strict, RepoCrowdsec, EnforcementOff, "off for the gateway is off on every website"},
		{WebsiteEnforcementModes{CRS: EnforcementOff}, RepoCRS, EnforcementOff, "the website sets it"},
		{WebsiteEnforcementModes{CRS: EnforcementOff}, RepoLocal, EnforcementDetect, "a repository the website leaves open"},
		{WebsiteEnforcementModes{}, RepoCRS, EnforcementBlock, "a website without a mode"},
		{strict, Repository{}, EnforcementMode{}, "no such repository"},
	} {
		if got := c.website.InForce(c.repository, gateway[c.repository]); got != c.want {
			t.Errorf("%s: %q, want %q (%s)", c.repository, got, c.want, c.why)
		}
	}
}
