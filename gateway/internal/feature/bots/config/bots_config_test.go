package config

import (
	"testing"

	"github.com/deutschland-schild/schild/contract/bots"
)

// Without settings the ranges are checked and fetched (D67), and no address of a client
// goes to a resolver. The contract with the vectors has the same defaults.
func TestDefaults(t *testing.T) {
	var unset, set BotsConfig
	set.SetDefaults()
	for name, b := range map[string]BotsConfig{"unset": unset, "defaults set": set} {
		if !b.RangesOn() || b.FCrDNSOn() || !b.FetchOn() {
			t.Errorf("%s: %+v", name, b)
		}
		if bots.DefaultOptions.Ranges != b.RangesOn() || bots.DefaultOptions.FCrDNS != b.FCrDNSOn() {
			t.Errorf("%s: %+v, and the contract has %+v", name, b, bots.DefaultOptions)
		}
	}
	if set.Verify.Ranges == nil || set.Verify.FCrDNS == nil || set.RangesFetch == nil {
		t.Errorf("SetDefaults left something unset: %+v", set)
	}
	if err := set.Check(); err != nil {
		t.Error(err)
	}
}

func TestDefaultsKeepWhatIsSet(t *testing.T) {
	on, off := true, false
	b := BotsConfig{Verify: VerifyConfig{Ranges: &off, FCrDNS: &on}, RangesFetch: &off}
	b.SetDefaults()
	if b.RangesOn() || !b.FCrDNSOn() || b.FetchOn() {
		t.Errorf("%+v", b)
	}
}
