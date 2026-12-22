package app

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	clusterimpl "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
)

// The numbers of the generated rules: a key keeps its number, a new key
// takes the next one, and the number of a key that is gone is not given
// to the next key.
func TestExceptionNumbers(t *testing.T) {
	var n exceptionNumbers
	n, err := n.with([]string{"b", "a"})
	if err != nil || n.Numbers["a"] != contractapi.ExceptionIDMin || n.Numbers["b"] != contractapi.ExceptionIDMin+1 {
		t.Fatalf("the first two: %v %+v", err, n)
	}
	n, _ = n.with([]string{"b"})
	n, _ = n.with([]string{"b", "c"})
	if n.Numbers["b"] != contractapi.ExceptionIDMin+1 || n.Numbers["c"] != contractapi.ExceptionIDMin+2 || len(n.Numbers) != 2 {
		t.Fatalf("after a removal and a new key: %+v", n)
	}
	// At the end of the range it goes on at the start, past what is taken.
	n = exceptionNumbers{Next: contractapi.ExceptionIDMax, Numbers: map[string]int{"low": contractapi.ExceptionIDMin}}
	n, _ = n.with([]string{"low", "x", "y"})
	if n.Numbers["x"] != contractapi.ExceptionIDMax || n.Numbers["y"] != contractapi.ExceptionIDMin+1 || n.Numbers["low"] != contractapi.ExceptionIDMin {
		t.Fatalf("around the end of the range: %+v", n)
	}
	// A stored number outside the range, or held twice, is given anew.
	n = exceptionNumbers{Numbers: map[string]int{"a": 5, "b": contractapi.ExceptionIDMin, "c": contractapi.ExceptionIDMin}}
	n, _ = n.with([]string{"a", "b", "c"})
	got := []int{n.Numbers["a"], n.Numbers["b"], n.Numbers["c"]}
	slices.Sort(got)
	if got[0] != contractapi.ExceptionIDMin || got[1] != contractapi.ExceptionIDMin+1 || got[2] != contractapi.ExceptionIDMin+2 {
		t.Fatalf("numbers that cannot stand: %+v", n)
	}
}

func testGrant(path, rule, created string) contractapi.ExceptionGrant {
	return contractapi.ExceptionGrant{Key: contractapi.ExceptionKey("shop.example", path, "ARGS:q", "crs"), Rule: rule, Website: "shop.example", Hosts: []string{"shop.example"},
		Path: path, Target: "ARGS:q", Repository: "crs", Reason: "r", SetBy: contractapi.SetByDashboard, Created: created}
}

// The codec of the grants: one entry per rule of an exception, and only a
// grant under its own key is put in.
func TestExceptionCodec(t *testing.T) {
	split, join := clusterimpl.NamedCodec(nameGrant)
	a, b := testGrant("/a", "941100", "2026-12-14T10:00:00Z"), testGrant("/a", "942100", "2026-12-14T10:00:00Z")
	blob, _ := json.Marshal([]contractapi.ExceptionGrant{a, b})
	entries, err := split(blob)
	ka, kb := contractapi.GrantEntryKey(a.Key, a.Rule), contractapi.GrantEntryKey(b.Key, b.Rule)
	if err != nil || len(entries) != 2 || entries[ka] == nil || entries[kb] == nil {
		t.Fatalf("split: %v %v", err, entries)
	}
	if ka != fmt.Sprintf(`["%s","941100"]`, a.Key) {
		t.Fatalf("the key of an entry is %s", ka)
	}
	other := testGrant("/b", "941100", "2026-12-14T10:00:00Z")
	ko := contractapi.GrantEntryKey(other.Key, other.Rule)
	rawOther, _ := json.Marshal(other)
	bad := other
	bad.Key = a.Key // a grant under the key of another value
	rawBad, _ := json.Marshal(bad)
	next, err := join(blob, map[string][]byte{
		ko:                               rawOther,
		ka:                               rawOther, // under the key of another entry
		"":                               blob,     // the whole value as one piece, as a build that does not know the thing shares it
		`l["x"]`:                         []byte(`{"id":"x"}`),
		`["` + a.Key + `","941100","x"]`: rawOther,
		contractapi.GrantEntryKey(bad.Key, bad.Rule): rawBad,
	}, []string{kb, "", `[1900000]`})
	if err != nil {
		t.Fatal(err)
	}
	var got []contractapi.ExceptionGrant
	if err := json.Unmarshal(next, &got); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, g := range got {
		names = append(names, g.Path+":"+g.Rule)
	}
	if strings.Join(names, " ") != "/a:941100 /b:941100" {
		t.Fatalf("join put in %v", names)
	}
	if _, err := split([]byte(`[{"id":1900000,"path":"/a","rule":"941100"}]`)); err == nil {
		t.Fatal("a list of the earlier build was read as grants")
	}
	if e, err := split(nil); err != nil || len(e) != 0 {
		t.Fatalf("no value: %v %v", e, err)
	}
}

// Two gateways that held the same list of the earlier build, in any order,
// make the same grants of it.
func TestTakeExceptionsV2IsTheSameOnEveryGateway(t *testing.T) {
	list := []exceptionV2{
		{ID: 1900003, Website: "shop.example", Hosts: []string{"shop.example"}, Path: "/a", Target: "ARGS:q", Repository: "crs", Rules: []string{"941100", "942100"}, Reason: "late", SetBy: "dashboard", Created: "2026-12-02T10:00:00Z"},
		{ID: 1900001, Website: "shop.example", Hosts: []string{"shop.example"}, Path: "/a", Target: "ARGS:q", Repository: "crs", Rules: []string{"941100"}, Reason: "early", Created: "2026-12-01T10:00:00Z", TokenID: "tok_000000000001", TokenLabel: "agent"},
		{ID: 1900002, Website: "shop.example", Hosts: []string{"shop.example"}, Path: "/b", Target: "ARGS:q", Repository: "local", Rules: []string{"941100"}, Created: "2026-12-01T10:00:00Z"},
	}
	take := func(order ...int) (string, exceptionNumbers, int) {
		var in []exceptionV2
		for _, i := range order {
			in = append(in, list[i])
		}
		raw, _ := json.Marshal(in)
		grants, nums, skipped, err := takeExceptionsV2(raw, nil, exceptionNumbers{})
		if err != nil {
			t.Fatal(err)
		}
		slices.SortFunc(grants, func(a, b contractapi.ExceptionGrant) int { return strings.Compare(a.Rule, b.Rule) })
		out, _ := json.Marshal(grants)
		return string(out), nums, skipped
	}
	g1, n1, s1 := take(0, 1, 2)
	g2, n2, s2 := take(2, 1, 0)
	if g1 != g2 || !n1.same(n2) || s1 != 1 || s2 != 1 {
		t.Fatalf("two orders of one list:\n%s\n%s\n%+v %+v, skipped %d %d", g1, g2, n1, n2, s1, s2)
	}
	var grants []contractapi.ExceptionGrant
	_ = json.Unmarshal([]byte(g1), &grants)
	// The rule both held keeps the older one, set by an agent before ADR-0006.
	if len(grants) != 2 || grants[0].Rule != "941100" || grants[0].Reason != "early" || grants[0].SetBy != contractapi.SetByAgent || grants[1].Reason != "late" {
		t.Fatalf("the grants are %s", g1)
	}
	if !n1.TookV2 || n1.Numbers[grants[0].Key] != 1900001 || n1.Next != 1900004 {
		t.Fatalf("the numbers are %+v", n1)
	}
}
