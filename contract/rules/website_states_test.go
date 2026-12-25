package rules

import "testing"

// contracts/website-scope.md sections 3 and 4: the state of a rule repository on a website.
func TestStateOfAWebsite(t *testing.T) {
	strict := WebsiteStates{CRS: StateDetect, Crowdsec: StateBlock, Local: StateBlock}
	gateway := map[Repository]State{RepoCRS: StateBlock, RepoCrowdsec: StateOff, RepoLocal: StateDetect}
	for _, c := range []struct {
		website    WebsiteStates
		repository Repository
		want       State
		why        string
	}{
		{strict, RepoCRS, StateDetect, "the website sets it"},
		{strict, RepoLocal, StateBlock, "a website may be stricter than the gateway"},
		{strict, RepoCrowdsec, StateOff, "off for the gateway is off on every website"},
		{WebsiteStates{CRS: StateOff}, RepoCRS, StateOff, "the website sets it"},
		{WebsiteStates{CRS: StateOff}, RepoLocal, StateDetect, "a repository the website leaves open"},
		{WebsiteStates{}, RepoCRS, StateBlock, "a website without a state"},
		{strict, Repository{}, State{}, "no such repository"},
	} {
		if got := c.website.InForce(c.repository, gateway[c.repository]); got != c.want {
			t.Errorf("%s: %q, want %q (%s)", c.repository, got, c.want, c.why)
		}
	}
}
