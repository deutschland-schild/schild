//go:build !release

package test

import (
	"context"
	"encoding/json"
	"github.com/deutschland-schild/schild/contract/integration"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl"
)

// shopGateway is a single gateway in front of the website shop.example
// that blocks.
func shopGateway(t *testing.T, dir string) *apptest.Harness {
	t.Helper()
	h := apptest.New(t, apptest.Options{Mode: "autoblock", Dir: dir})
	h.Gateway.UseWebsites(modules.NewWebsitesOfConfig(websites.Input{Mode: websites.ModeProxy, SiteHosts: []string{"shop.example"}}))
	return h
}

// sqlIn posts a text that rule 942100 stops in a field of /kontakt.
func sqlIn(h *apptest.Harness, field string) int {
	return h.Visit("POST", "/kontakt", "198.51.100.20", "application/x-www-form-urlencoded", field+"=1%27+OR+%271%27%3D%271").StatusCode
}

func shopReq(target string, rules ...string) contractapi.ExceptionRequest {
	return contractapi.ExceptionRequest{Website: "shop.example", Path: "/kontakt", Target: target, Repository: "crs", Rules: rules, Reason: "SQL examples in the contact form"}
}

func shown(h *apptest.Harness) string {
	var out []string
	for _, x := range apptest.RuleExceptionsOf(h.Gateway).AllExceptions() {
		out = append(out, x.Target+"["+strings.Join(x.Rules, ",")+"]")
	}
	return strings.Join(out, " ")
}

// A request for a value that has an exception adds its rules to it: one
// exception, one key, one generated rule, and the rules of both requests
// are off for the field. The same request again changes nothing and writes
// no event.
func TestARequestForAValueWithAnExceptionAddsItsRules(t *testing.T) {
	h := shopGateway(t, "")
	ctx := context.Background()
	if got := sqlIn(h, "message"); got != 403 {
		t.Fatalf("before: %d", got)
	}
	x, err := apptest.CreateRuleException(ctx, h.Gateway, shopReq("ARGS:message", "932235"))
	if err != nil {
		t.Fatal(err)
	}
	if got := sqlIn(h, "message"); got != 403 {
		t.Fatalf("with an exception for another rule: %d", got)
	}
	y, err := apptest.CreateRuleExceptionAs(ctx, h.Gateway, shopReq("ARGS:message", "942100", "941100"), author.Agent, "tok_000000000001", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if y.Key != x.Key || y.RuleNumber != x.RuleNumber || strings.Join(y.Rules, ",") != "932235,941100,942100" {
		t.Fatalf("the second request answered %+v, the first %+v", y, x)
	}
	// Reason, author and time are those of the oldest rule; of two rules
	// of the same second, those of the lower rule, which the first request
	// set.
	if y.SetBy != author.Dashboard || y.Created != x.Created || y.TokenID != "" {
		t.Fatalf("the exception names %s %s %s, want the first request", y.SetBy, y.TokenID, y.Created)
	}
	if got := sqlIn(h, "message"); got != 200 {
		t.Fatalf("with the rules of both requests: %d", got)
	}
	// Another spelling of the same field is the same value.
	z, err := apptest.CreateRuleException(ctx, h.Gateway, shopReq("ARGS:Message", "942100"))
	if err != nil || z.Key != x.Key || shown(h) != "ARGS:message[932235,941100,942100]" {
		t.Fatalf("the same field in capitals: %v %+v, listed %s", err, z, shown(h))
	}
	h.Flush()
	rows, _, _ := stored_events.ListEvents(ctx, apptest.DatabaseOf(h.Gateway), stored_events.EventFilter{Type: events.RuleExceptionSet}, 0, 10)
	var set []string
	for _, r := range rows {
		var e struct {
			Data events.RuleExceptionChange `json:"data"`
		}
		_ = json.Unmarshal(r.Body, &e)
		if e.Data.Key != x.Key || e.Data.ID != x.RuleNumber {
			t.Errorf("an event names key %s and rule %d, want %s and %d", e.Data.Key, e.Data.ID, x.Key, x.RuleNumber)
		}
		set = append(set, strings.Join(e.Data.Rules, ","))
	}
	if len(set) != 2 || !(set[0] == "932235" && set[1] == "941100,942100" || set[1] == "932235" && set[0] == "941100,942100") {
		t.Fatalf("the events name the rules %v, want what each request added and none for the request that added nothing", set)
	}
	// A request names 16 rules at most. More rules for one value arrive as
	// several requests and are one exception with one generated rule, which
	// builds and holds.
	var many []string
	for id := 911100; id < 945000 && len(many) < 2*contractapi.MaxExceptionRules; id += 10 {
		if !slices.Contains(z.Rules, strconv.Itoa(id)) && h.Module[*impl.WAFService]().HasRule(rules.RepoCRS, strconv.Itoa(id)) {
			many = append(many, strconv.Itoa(id))
		}
	}
	if len(many) != 2*contractapi.MaxExceptionRules {
		t.Fatalf("the CRS of the test has %d rules to name, the case needs %d", len(many), 2*contractapi.MaxExceptionRules)
	}
	for _, part := range [][]string{many[:contractapi.MaxExceptionRules], many[contractapi.MaxExceptionRules:]} {
		if z, err = apptest.CreateRuleException(ctx, h.Gateway, shopReq("ARGS:message", part...)); err != nil {
			t.Fatalf("16 more rules for the value: %v", err)
		}
	}
	if list := apptest.RuleExceptionsOf(h.Gateway).AllExceptions(); len(list) != 1 || len(list[0].Rules) != 3+len(many) || z.RuleNumber != x.RuleNumber {
		t.Fatalf("after 32 more rules the gateway lists %d exceptions, the first with %d rules", len(list), len(z.Rules))
	}
	if got := sqlIn(h, "message"); got != 200 {
		t.Fatalf("with 35 rules in one exception: %d", got)
	}
	// The removal of all 35 is events the schema takes: 16 rules each at
	// most, every rule once. apptest validates events and drops others.
	if ok, err := apptest.RemoveRuleException(ctx, h.Gateway, x.Key, nil); err != nil || !ok {
		t.Fatalf("remove: %v %v", ok, err)
	}
	h.Flush()
	rows, _, _ = stored_events.ListEvents(ctx, apptest.DatabaseOf(h.Gateway), stored_events.EventFilter{Type: events.RuleExceptionRemoved}, 0, 10)
	var removed []string
	for _, r := range rows {
		var e struct {
			Data events.RuleExceptionChange `json:"data"`
		}
		_ = json.Unmarshal(r.Body, &e)
		if len(e.Data.Rules) > contractapi.MaxExceptionRules || e.Data.Key != x.Key {
			t.Errorf("a removal event names %d rules of %s", len(e.Data.Rules), e.Data.Key)
		}
		removed = append(removed, e.Data.Rules...)
	}
	slices.Sort(removed)
	if len(rows) != 3 || len(slices.Compact(removed)) != 3+len(many) {
		t.Fatalf("the removal is %d events with %d rules, want 3 events with %d rules", len(rows), len(removed), 3+len(many))
	}
}

// A change of the group that the store refuses leaves the number of an
// exception that stands, also over a restart.
func TestARefusedChangeKeepsTheNumberOfAnException(t *testing.T) {
	dir := t.TempDir()
	h := shopGateway(t, dir)
	ctx := context.Background()
	x, err := apptest.CreateRuleException(ctx, h.Gateway, shopReq("ARGS:message", "941100"))
	if err != nil {
		t.Fatal(err)
	}
	old, _ := json.Marshal(apptest.ExceptionGrants(h.Gateway))
	if _, err = apptest.CreateRuleException(ctx, h.Gateway, shopReq("ARGS:message", "942100")); err != nil {
		t.Fatal(err)
	}
	if err = apptest.TakeStaleRuleExceptions(h.Gateway, old); err == nil {
		t.Fatal("a change against a list that is not the stored one was taken")
	}
	if got := apptest.RuleExceptionsOf(h.Gateway).AllExceptions()[0].RuleNumber; got != x.RuleNumber {
		t.Fatalf("after the refused change the exception has number %d, want %d", got, x.RuleNumber)
	}
	if err = h.Stop(); err != nil {
		t.Fatal(err)
	}
	h = shopGateway(t, dir)
	if got := apptest.RuleExceptionsOf(h.Gateway).AllExceptions()[0].RuleNumber; got != x.RuleNumber {
		t.Fatalf("after a restart the exception has number %d, want %d", got, x.RuleNumber)
	}
}

// A grant of the earlier build that is older than a stored grant for the
// same rule replaces it at the takeover, and the next start reads the same.
func TestTheTakeoverStoresAGrantItReplaced(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "data", "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	key := contractapi.ExceptionKey("shop.example", "/kontakt", "ARGS:message", "crs")
	later := []contractapi.ExceptionGrant{{Key: key, Rule: "942100", Website: "shop.example", Hosts: []string{"shop.example"}, Path: "/kontakt", Target: "ARGS:message",
		Repository: "crs", Reason: "later", SetBy: author.Dashboard, Created: "2026-12-03T10:00:00Z"}}
	before := []map[string]any{{"id": 1900000, "website": "shop.example", "hosts": []string{"shop.example"}, "path": "/kontakt", "target": "ARGS:message",
		"repository": "crs", "rules": []string{"942100"}, "reason": "from before", "set_by": "agent", "token_id": "tok_000000000001", "token_label": "agent", "created": "2026-12-01T10:00:00Z"}}
	for k, v := range map[string]any{apptest.RuleExceptionsKey: later, apptest.RuleExceptionsV2Key: before} {
		raw, _ := json.Marshal(v)
		if err := st.Put(context.Background(), k, raw); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	for start := 1; start <= 2; start++ {
		h := shopGateway(t, dir)
		if list := apptest.RuleExceptionsOf(h.Gateway).AllExceptions(); len(list) != 1 || list[0].Reason != "from before" || list[0].RuleNumber != 1900000 {
			t.Fatalf("start %d lists %+v, want the older grant with number 1900000", start, list)
		}
		if err := h.Stop(); err != nil {
			t.Fatal(err)
		}
	}
}

// A request that fails changes nothing: no exception, no rule, no number
// given away. The same request again sets the exception once.
func TestAFailedRequestSentAgainSetsOneException(t *testing.T) {
	h := shopGateway(t, "")
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := apptest.CreateRuleException(gone, h.Gateway, shopReq("ARGS:message", "942100")); err == nil {
		t.Fatal("a request whose store write fails was answered as set")
	}
	if got := sqlIn(h, "message"); got != 403 || shown(h) != "" {
		t.Fatalf("after the failed request: %d, listed %q", got, shown(h))
	}
	x, err := apptest.CreateRuleException(context.Background(), h.Gateway, shopReq("ARGS:message", "942100"))
	if err != nil {
		t.Fatal(err)
	}
	again, err := apptest.CreateRuleException(context.Background(), h.Gateway, shopReq("ARGS:message", "942100"))
	if err != nil || again.Key != x.Key || again.RuleNumber != x.RuleNumber || shown(h) != "ARGS:message[942100]" {
		t.Fatalf("the request sent again: %v %+v, listed %s", err, again, shown(h))
	}
	if got := sqlIn(h, "message"); got != 200 {
		t.Fatalf("after the request: %d", got)
	}
}

// A portal adds a rule to an exception the operator set. The portal reads
// the exception as its own and removes what it set: its rule. The
// operator's rule stays, and the exception then reads as the operator's.
func TestAPortalRemovesTheRulesItSet(t *testing.T) {
	h := shopGateway(t, "")
	ctx := context.Background()
	x, err := apptest.CreateRuleException(ctx, h.Gateway, shopReq("ARGS:message", "941100"))
	if err != nil {
		t.Fatal(err)
	}
	if removal, _ := apptest.RemovePortalException(ctx, h.Gateway, "shop.example", x.Key); removal != integration.NotOwn {
		t.Fatalf("a portal removed an exception of the operator: %v", removal)
	}
	req := shopReq("ARGS:message", "942100")
	req.Reason = "asked by the shop"
	p, err := apptest.CreateRuleExceptionAs(ctx, h.Gateway, req, author.Integration, "pk_000000000001", "portal")
	if err != nil {
		t.Fatal(err)
	}
	if p.Key != x.Key || p.SetBy != author.Integration || p.Reason != "asked by the shop" || strings.Join(p.Rules, ",") != "941100,942100" {
		t.Fatalf("the portal reads %+v", p)
	}
	if got := apptest.RuleExceptionsOf(h.Gateway).AllExceptions()[0]; got.SetBy != author.Dashboard || got.Reason != x.Reason {
		t.Fatalf("the operator reads %+v", got)
	}
	if removal, _ := apptest.RemovePortalException(ctx, h.Gateway, "other.example", x.Key); removal != integration.NotFound {
		t.Fatal("a portal of another website found the exception")
	}
	if removal, err := apptest.RemovePortalException(ctx, h.Gateway, "shop.example", x.Key); removal != integration.Removed || err != nil {
		t.Fatalf("the portal removes its rule: %v %v", removal, err)
	}
	list := apptest.PortalExceptions(ctx, h.Gateway, "shop.example")
	if len(list) != 1 || list[0].SetBy != author.Dashboard || strings.Join(list[0].Rules, ",") != "941100" {
		t.Fatalf("after the portal removed its rule it reads %+v", list)
	}
}

// A single gateway that held exceptions of the earlier build
// (rule_exceptions_v2) starts with this build: every exception is in
// force, once, under its key and with the number its rule had. What is
// removed afterwards does not come back with the next start.
func TestSingleGatewayTakesOverTheExceptionsOfTheEarlierBuild(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "data", "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	old := func(id int, target, created string, rules ...string) map[string]any {
		return map[string]any{"id": id, "website": "shop.example", "hosts": []string{"shop.example"}, "path": "/kontakt", "target": target,
			"repository": "crs", "rules": rules, "reason": "from before", "set_by": "agent", "token_id": "tok_000000000001", "token_label": "agent", "created": created}
	}
	raw, _ := json.Marshal([]map[string]any{
		old(1900004, "ARGS:message", "2026-12-01T10:00:00Z", "942100"),
		old(1900002, "ARGS:other", "2026-12-02T10:00:00Z", "942100"),
		old(1977777, "ARGS:other", "2026-12-02T10:00:00Z", "942100"), // the same under a second number
		old(1900009, "ARGS:other", "2026-12-03T10:00:00Z", "932235"), // the same value, another rule
	})
	if err := st.Put(context.Background(), apptest.RuleExceptionsV2Key, raw); err != nil {
		t.Fatal(err)
	}
	st.Close()

	h := shopGateway(t, dir)
	const want = "ARGS:message[942100] ARGS:other[932235,942100]"
	if got := shown(h); got != want {
		t.Fatalf("after the upgrade the gateway lists %s, want %s", got, want)
	}
	numbers := map[string]int{}
	for _, x := range apptest.RuleExceptionsOf(h.Gateway).AllExceptions() {
		numbers[x.Target] = x.RuleNumber
		if x.Key != contractapi.ExceptionKey("shop.example", "/kontakt", x.Target, "crs") || x.Reason != "from before" || x.SetBy != author.Agent || x.TokenID != "tok_000000000001" {
			t.Fatalf("took over %+v", x)
		}
	}
	if numbers["ARGS:message"] != 1900004 || numbers["ARGS:other"] != 1900002 {
		t.Fatalf("the rules have the numbers %v, want those of before (the lowest where two became one)", numbers)
	}
	if a, b := sqlIn(h, "message"), sqlIn(h, "other"); a != 200 || b != 200 {
		t.Fatalf("the exceptions of before are not in force: %d %d", a, b)
	}
	// A new exception does not take the number of one of before.
	n, err := apptest.CreateRuleException(context.Background(), h.Gateway, shopReq("ARGS:new", "942100"))
	if err != nil || n.RuleNumber == 1900004 || n.RuleNumber == 1900002 || n.RuleNumber == 1977777 || n.RuleNumber == 1900009 {
		t.Fatalf("a new exception: %v, rule number %d", err, n.RuleNumber)
	}
	if ok, err := apptest.RemoveRuleException(context.Background(), h.Gateway, contractapi.ExceptionKey("shop.example", "/kontakt", "ARGS:message", "crs"), nil); err != nil || !ok {
		t.Fatalf("remove: %v %v", ok, err)
	}
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	h = shopGateway(t, dir)
	if got := shown(h); got != "ARGS:other[932235,942100] ARGS:new[942100]" {
		t.Fatalf("after one more start the gateway lists %s", got)
	}
	for _, x := range apptest.RuleExceptionsOf(h.Gateway).AllExceptions() {
		if x.Target == "ARGS:other" && x.RuleNumber != 1900002 || x.Target == "ARGS:new" && x.RuleNumber != n.RuleNumber {
			t.Fatalf("%s has the rule number %d after the restart", x.Target, x.RuleNumber)
		}
	}
	if a, b := sqlIn(h, "message"), sqlIn(h, "other"); a != 403 || b != 200 {
		t.Fatalf("after the restart: the removed one %d, the kept one %d", a, b)
	}
}
