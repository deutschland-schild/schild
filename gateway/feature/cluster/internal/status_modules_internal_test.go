package internal

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	group "github.com/deutschland-schild/schild/gateway/feature/cluster"
)

func TestTheWordLeavesTheModulesOutWhenItGetsTooLong(t *testing.T) {
	v := nodeVersions{Config: strings.Repeat("a", 64), Version: "1.0.0", Modules: []string{"geo", "waf"}}
	var got nodeVersions
	body, err := configWord(v)
	if err != nil || json.Unmarshal(body, &got) != nil || !slices.Equal(got.Modules, v.Modules) {
		t.Fatalf("a short word lost its modules: %s %v", body, err)
	}
	for i := range 100 {
		v.Modules = append(v.Modules, fmt.Sprintf("a_module_of_somebody_else_%d", i))
	}
	body, err = configWord(v)
	if err != nil || len(body) > maxConfigWord {
		t.Fatalf("the word has %d bytes, %v", len(body), err)
	}
	if got = (nodeVersions{}); json.Unmarshal(body, &got) != nil || got.Modules != nil || got.Config != v.Config || got.Version != v.Version {
		t.Errorf("the word lost more than its modules: %s", body)
	}
}

func TestCleanModules(t *testing.T) {
	if got := cleanModules([]string{"waf", "geo", "waf"}); !slices.Equal(got, []string{"geo", "waf"}) {
		t.Errorf("sorted and once: %v", got)
	}
	for name, told := range map[string][]string{
		"none": nil, "an empty name": {"waf", ""}, "a long name": {strings.Repeat("a", maxModuleName+1)},
		"markup": {"<b>"}, "upper case": {"WAF"}, "too many": slices.Repeat([]string{"waf"}, maxToldModules+1),
	} {
		if got := cleanModules(told); len(got) != 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestOnlyGatewaysOfTheSameVersionAreCompared(t *testing.T) {
	members := []group.GroupMember{{ID: "a", Version: "2"}, {ID: "b", Version: "2"}, {ID: "c", Version: "1"}, {ID: "d", Version: "2"}, {ID: "e"}}
	fillMissingModules(members, map[string][]string{
		"a": {"geo", "waf"}, "b": {"geo"}, "c": {"geo", "old"}, // d: a word without modules
		"e": {"geo"},
	})
	for i, want := range [][]string{nil, {"waf"}, nil, nil, nil} {
		if got := members[i].ModulesMissing; !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", members[i].ID, got, want)
		}
	}
}
