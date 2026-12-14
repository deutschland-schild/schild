package app

import (
	"bytes"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"testing"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	contract "github.com/deutschland-schild/schild/contract/cluster"
)

const exceptionIDSpan = contractapi.ExceptionIDMax - contractapi.ExceptionIDMin + 1

// idsAt makes freeExceptionID derive the given offsets, one per try, then
// the last one again and again. It returns how many it derived.
func idsAt(t *testing.T, seq ...int) *int {
	t.Helper()
	old := exceptionIDAt
	t.Cleanup(func() { exceptionIDAt = old })
	n := 0
	exceptionIDAt = func(_ []byte, try int) int {
		if try != n {
			t.Errorf("try %d came as number %d", try, n)
		}
		n++
		return seq[min(try, len(seq)-1)]
	}
	return &n
}

func exceptionsWith(ids ...int) []contractapi.RuleException {
	xs := make([]contractapi.RuleException, len(ids))
	for i, id := range ids {
		xs[i].ID = id
	}
	return xs
}

func exceptionFor(website, path, target, repository string, rules ...string) contractapi.RuleException {
	return contractapi.RuleException{Website: website, Path: path, Target: target, Repository: repository, Rules: rules}
}

// The id of a new exception is the one derived from it, from the whole
// range, both ends included.
func TestFreeExceptionIDIsTheDerivedOne(t *testing.T) {
	for _, d := range []int{0, 4711, exceptionIDSpan - 1} {
		n := idsAt(t, d)
		if got := freeExceptionID(exceptionsWith(contractapi.ExceptionIDMin+1), contractapi.RuleException{}); got != contractapi.ExceptionIDMin+d || *n != 1 {
			t.Fatalf("offset %d: id %d after %d tries", d, got, *n)
		}
	}
}

// A derived id that is taken is passed over for the next one.
func TestFreeExceptionIDGoesOnWhenTaken(t *testing.T) {
	n := idsAt(t, 7, 8, 7, 9)
	held := exceptionsWith(contractapi.ExceptionIDMin+7, contractapi.ExceptionIDMin+8)
	if got := freeExceptionID(held, contractapi.RuleException{}); got != contractapi.ExceptionIDMin+9 || *n != 4 {
		t.Fatalf("id %d after %d tries", got, *n)
	}
}

// Every derived id is taken (a range that is nearly full): the lowest free
// id, after a bounded number of tries.
func TestFreeExceptionIDFallsBackToTheLowestFree(t *testing.T) {
	n := idsAt(t, 1)
	held := exceptionsWith(contractapi.ExceptionIDMin, contractapi.ExceptionIDMin+1, contractapi.ExceptionIDMin+3)
	if got := freeExceptionID(held, contractapi.RuleException{}); got != contractapi.ExceptionIDMin+2 {
		t.Fatalf("id %d, want the lowest free id %d", got, contractapi.ExceptionIDMin+2)
	}
	if *n != exceptionIDTries {
		t.Fatalf("%d tries, want %d", *n, exceptionIDTries)
	}

	// All ids but one are taken: that one, whatever is derived.
	var full []contractapi.RuleException
	const free = contractapi.ExceptionIDMax - 5
	for id := contractapi.ExceptionIDMin; id <= contractapi.ExceptionIDMax; id++ {
		if id != free {
			full = append(full, contractapi.RuleException{ID: id})
		}
	}
	idsAt(t, 0)
	if got := freeExceptionID(full, contractapi.RuleException{}); got != free {
		t.Fatalf("id %d, want the only free id %d", got, free)
	}
}

// The derivation of the gateway. The same request gives the same id, on
// every gateway and after every start: these ids are fixed, a build that
// gives others does not merge the same exception with a gateway of this
// build. What differs in the scope or in a rule gives another id, and so
// does a text that moves from one field to the next.
func TestFreeExceptionIDFromTheRequest(t *testing.T) {
	x := exceptionFor("a.example", "/admin", "ARGS:html", "crs", "941100", "941160")
	fixed := []struct {
		x    contractapi.RuleException
		want int
	}{
		{x, 1939243},
		{exceptionFor("b.example", "/cms", "ARGS:body", "crs", "942100"), 1922575},
	}
	for _, f := range fixed {
		if got := freeExceptionID(nil, f.x); got != f.want {
			t.Errorf("%s%s: id %d, want %d", f.x.Website, f.x.Path, got, f.want)
		}
	}
	// What is not the request does not count.
	same := x
	same.ID, same.Hosts, same.Reason, same.SetBy, same.TokenID, same.TokenLabel, same.Created = 7, []string{"a.example"}, "other", contractapi.SetByAgent, "tok", "label", "2026-01-01T00:00:00Z"
	if got, want := freeExceptionID(nil, same), freeExceptionID(nil, x); got != want {
		t.Errorf("id %d with another reason, author and time, want %d", got, want)
	}
	others := []contractapi.RuleException{
		exceptionFor("b.example", "/admin", "ARGS:html", "crs", "941100", "941160"),
		exceptionFor("a.example", "/admin/", "ARGS:html", "crs", "941100", "941160"),
		exceptionFor("a.example", "/admin", "ARGS:body", "crs", "941100", "941160"),
		exceptionFor("a.example", "/admin", "ARGS:html", "crowdsec", "941100", "941160"),
		exceptionFor("a.example", "/admin", "ARGS:html", "crs", "941100"),
		exceptionFor("a.example", "/admin", "ARGS:html", "crs", "941100", "941160", "942100"),
		exceptionFor("a.example", "/adminARGS:html", "", "crs", "941100", "941160"),
		exceptionFor("a.example", "/admin", "ARGS:html", "crs", "941100,941160"),
	}
	seen := map[string]bool{string(exceptionIdentity(x)): true}
	for _, o := range others {
		id := string(exceptionIdentity(o))
		if seen[id] {
			t.Errorf("%+v reads as a request seen before: %s", o, id)
		}
		seen[id] = true
	}

	// Every id is in the range, a taken one is never given, and the tries
	// of one request differ: 256 exceptions on one website find their ids.
	var held []contractapi.RuleException
	taken := map[int]bool{}
	for i := range contractapi.MaxExceptions {
		id := freeExceptionID(held, exceptionFor("a.example", "/p"+strconv.Itoa(i), "ARGS:x", "crs", "941100"))
		if id < contractapi.ExceptionIDMin || id > contractapi.ExceptionIDMax {
			t.Fatalf("id %d is outside the range", id)
		}
		if taken[id] {
			t.Fatalf("id %d was taken", id)
		}
		taken[id] = true
		held = append(held, contractapi.RuleException{ID: id})
	}
	id := exceptionIdentity(x)
	if a, b := exceptionIDAt(id, 0), exceptionIDAt(id, 1); a == b || a < 0 || a >= exceptionIDSpan {
		t.Fatalf("tries 0 and 1 give the offsets %d and %d", a, b)
	}
}

// What the group holds under the id of an exception of this gateway is a
// change of it, the same exception set again, or another exception. Only
// the last takes something away.
func TestExceptionLost(t *testing.T) {
	held := exceptionFor("a.example", "/admin", "ARGS:html", "crs", "941100", "941160")
	held.SetBy, held.Created = contractapi.SetByDashboard, "2026-12-14T10:00:00Z"
	with := func(f func(x *contractapi.RuleException)) contractapi.RuleException {
		x := held
		x.Rules = slices.Clone(held.Rules)
		f(&x)
		return x
	}
	later := func(x *contractapi.RuleException) { x.Created = "2026-12-14T10:00:07Z" }
	for _, c := range []struct {
		name string
		now  contractapi.RuleException
		lost bool
	}{
		{"the same exception", held, false},
		{"a rule taken out", with(func(x *contractapi.RuleException) { x.Rules = []string{"941160"} }), false},
		{"set again later with another reason", with(func(x *contractapi.RuleException) { later(x); x.Reason = "again" }), false},
		{"set again by an agent", with(func(x *contractapi.RuleException) { later(x); x.SetBy, x.TokenID = contractapi.SetByAgent, "tok" }), false},
		{"set again with one rule more", with(func(x *contractapi.RuleException) { later(x); x.Rules = append(x.Rules, "942100") }), false},
		{"another creation with fewer rules", with(func(x *contractapi.RuleException) { later(x); x.Rules = []string{"941160"} }), true},
		{"another creation with other rules", with(func(x *contractapi.RuleException) { later(x); x.Rules = []string{"942100"} }), true},
		{"other rules in the same second", with(func(x *contractapi.RuleException) { x.Rules = []string{"942100"} }), true},
		{"another website", with(func(x *contractapi.RuleException) { x.Website = "b.example" }), true},
		{"another path", with(func(x *contractapi.RuleException) { x.Path = "/cms" }), true},
		{"another target", with(func(x *contractapi.RuleException) { x.Target = "ARGS:body" }), true},
		{"another repository", with(func(x *contractapi.RuleException) { x.Repository = "crowdsec" }), true},
	} {
		if got := exceptionLost(held, c.now); got != c.lost {
			t.Errorf("%s: lost %v, want %v", c.name, got, c.lost)
		}
	}
}

// The gateway logs an exception it held and the group replaced by another
// one, and only that: no line for a change, for the same exception set
// again, for an id the group does not hold any more, or for an exception
// this gateway never brought in step (the sync keeps and logs that one).
func TestNoteReplacedExceptionsLogsOnlyALoss(t *testing.T) {
	const key = contract.ClassSettings + "/" + ruleExceptionsKey
	x := func(id int, created, path string, rules ...string) contractapi.RuleException {
		e := exceptionFor("a.example", path, "ARGS:html", "crs", rules...)
		e.ID, e.SetBy, e.Created = id, contractapi.SetByDashboard, created
		return e
	}
	const t0, t1 = "2026-12-14T10:00:00Z", "2026-12-14T10:00:07Z"
	held := []contractapi.RuleException{
		x(1900001, t0, "/changed", "941100", "941160"),
		x(1900002, t0, "/again", "941100"),
		x(1900003, t0, "/removed", "941100"),
		x(1900004, t0, "/lost-scope", "941100"),
		x(1900005, t0, "/lost-rules", "941100"),
		x(1900006, t0, "/never-in-step", "941100"),
	}
	next := []contractapi.RuleException{
		x(1900001, t0, "/changed", "941160"),
		x(1900002, t1, "/again", "941100"),
		x(1900004, t1, "/other", "941100"),
		x(1900005, t1, "/lost-rules", "942100"),
		x(1900006, t1, "/other", "941100"),
		x(1900007, t1, "/new", "941100"),
	}
	var out bytes.Buffer
	a := &App{log: slog.New(slog.NewTextHandler(io.MultiWriter(&out), nil)), exceptions: held, sharedMarks: map[string]map[string]string{key: {
		"[1900001]": "h", "[1900002]": "h", "[1900003]": "h", "[1900004]": "h", "[1900005]": "h",
	}}}
	a.noteReplacedExceptions(next)
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if !strings.Contains(line, "the group holds another rule exception under the id of one this gateway held") {
			t.Errorf("unexpected line: %s", line)
		}
		for _, f := range strings.Fields(line) {
			if id, ok := strings.CutPrefix(f, "id="); ok {
				got = append(got, id)
			}
		}
	}
	if want := "1900004 1900005"; strings.Join(got, " ") != want {
		t.Fatalf("logged the ids %v, want %s\n%s", got, want, out.String())
	}
	for _, want := range []string{"path=/lost-scope", "now_path=/other", "rules=941100", "now_rules=942100"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the log does not say %s:\n%s", want, out.String())
		}
	}
}
