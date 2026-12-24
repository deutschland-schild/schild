//go:build !release

package core_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	dashboard "github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl"
)

const threeWebsites = `{
	auto_https off
}

http://a.example:{port}, http://www.a.example:{port} {
	schild
	reverse_proxy {backend}
}

http://b.example:{port} {
	schild
	reverse_proxy {backend}
}

http://c.example:{port} {
	schild
	reverse_proxy {backend}
}
`

// FEAT-02, FEAT-04 (contracts/website-scope.md sections 3 and 4): the state of
// a rule repository set for one website in schild.yaml holds on that
// website, on every host of it, and changes no decision on another. A
// website without a state has the one of the gateway.
func TestRuleRepositoryStateOfOneWebsite(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: threeWebsites, Extra: `websites:
  a.example:
    rules:
      crs: { state: detect }
  c.example:
    rules:
      crs: { state: "off" }
`})
	base := "http://" + h.IngressAddr
	_, port, _ := strings.Cut(h.IngressAddr, ":")
	const attack = "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
	visit := func(host string) int {
		t.Helper()
		code, _ := getHost(t, base+attack, host+":"+port)
		return code
	}
	// Detect on a.example, on both of its hosts; off on c.example. The
	// website with the state of the gateway comes last: its block counts
	// for the client.
	for _, host := range []string{"a.example", "www.a.example", "c.example"} {
		if code := visit(host); code != 200 {
			t.Errorf("%s: %d, want the request passed", host, code)
		}
	}
	if code := visit("b.example"); code != 403 {
		t.Errorf("b.example: %d, want the block of the gateway state", code)
	}
	h.Flush()
	ctx := context.Background()
	sitesOf := func(outcome string) []string {
		t.Helper()
		rows, _, err := stored_events.ListEvents(ctx, apptest.DatabaseOf(h.Gateway), stored_events.EventFilter{Outcome: outcome}, 0, 20)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range rows {
			out = append(out, r.Site)
		}
		return out
	}
	if got := sitesOf("would_block"); len(got) != 2 || got[0] != "a.example" || got[1] != "a.example" {
		t.Errorf("events would_block of the websites %v, want two of a.example and none of c.example", got)
	}
	if got := sitesOf("blocked"); len(got) != 1 || got[0] != "b.example" {
		t.Errorf("events blocked of the websites %v, want one of b.example", got)
	}
	// Off: the request reads as on a gateway without the rules. Its event
	// names no rule and has no score.
	rows, _, err := stored_events.ListEvents(ctx, apptest.DatabaseOf(h.Gateway), stored_events.EventFilter{}, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, r := range rows {
		if r.Site != "c.example" {
			continue
		}
		seen = true
		if r.Score != 0 || len(r.Rules) != 0 || r.Outcome != "passed" {
			t.Errorf("event of c.example: outcome %q, score %d, rules %v; want passed, 0 and none", r.Outcome, r.Score, r.Rules)
		}
	}
	if !seen {
		t.Error("no event of c.example: the test cannot say what its event holds")
	}
	// The status of a website says its own state of the CRS; the website
	// with the state of the gateway has no such reason.
	crsReasons := map[string]string{}
	for _, w := range core.RunningModule[*dashboard.DashboardService](t, h.Gateway).WebsiteList(time.Now()).Websites {
		for _, r := range w.Reasons {
			if strings.HasPrefix(r.Code, "crs_") {
				crsReasons[w.ID] += r.Code
			}
		}
		if (w.ID == "a.example" || w.ID == "c.example") && w.Status != "attention" && w.Status != "disrupted" {
			t.Errorf("status of %s: %q, want attention", w.ID, w.Status)
		}
	}
	if got, want := fmt.Sprint(crsReasons), "map[a.example:crs_detect c.example:crs_off]"; got != want {
		t.Errorf("reasons of the websites: %s, want %s", got, want)
	}
	// The repository names the websites with a state of their own; the
	// other repositories name none.
	h.Login()
	code, body := h.API("GET", "/rule-repositories", nil)
	var list struct {
		Items []struct {
			ID       string `json:"id"`
			State    string `json:"state"`
			Websites []struct {
				Website, State, Effect string
			} `json:"websites"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &list); code != 200 || err != nil {
		t.Fatalf("rule repositories: %d %v %s", code, err, body)
	}
	for _, r := range list.Items {
		got := fmt.Sprint(r.Websites)
		want := "[]"
		if r.ID == "crs" {
			want = "[{a.example detect detect} {c.example off off}]"
		}
		if got != want {
			t.Errorf("websites of %s: %s, want %s", r.ID, got, want)
		}
	}
}

// A repository the gateway has off is off on every website: the one WAF
// instance does not load its rules, and no state of a website brings them
// back. The request passes with or without this rule; what the test adds is
// that the gateway starts with such a file and names the state as off.
func TestWebsiteCannotSwitchOnARepositoryTheGatewayHasOff(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: threeWebsites, Rules: "  crs: {state: \"off\"}\n", Extra: `websites:
  a.example:
    rules:
      crs: { state: block }
`})
	_, port, _ := strings.Cut(h.IngressAddr, ":")
	if code, _ := getHost(t, "http://"+h.IngressAddr+"/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "a.example:"+port); code != 200 {
		t.Errorf("a.example: %d, want the request passed", code)
	}
	if s := h.Gateway.Config().RuleState("a.example", rules.RepoCRS, apptest.Module[*impl.WAFService](h).State(rules.RepoCRS)); s != rules.StateOff {
		t.Errorf("state of crs on a.example: %q, want off", s)
	}
	// The view says both: what the website set, and that it does nothing.
	crs, err := apptest.Module[*impl.WAFService](h).Repository(rules.RepoCRS)
	if err != nil || len(crs.Websites) != 1 || crs.Websites[0].State != rules.StateBlock || crs.Websites[0].Effect != "off" {
		t.Errorf("websites of crs: %+v %v, want a.example with state block and effect off", crs.Websites, err)
	}
}

// A Caddyfile that no longer has the website of a setting is loaded: the
// reload warns and names the id, and the setting applies to no website. The
// host that moved to another website has the state of that website.
func TestReloadWarnsOfSettingsForAWebsiteThatIsGone(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: threeWebsites, Extra: `websites:
  a.example:
    rules:
      crs: { state: detect }
`})
	h.WaitFor("the ingress of the start runs", func() bool {
		_, err := reloadOf(h)
		return err == nil
	})
	if res, err := reloadOf(h); err != nil || len(res.Warnings) != 0 {
		t.Fatalf("reload of the same Caddyfile: %v, warnings %v", err, res.Warnings)
	}
	_, port, _ := strings.Cut(h.IngressAddr, ":")
	// a.example moves into the block of b.example: no website a.example.
	moved := strings.NewReplacer("{backend}", strings.TrimPrefix(h.Backend.URL, "http://"), "{port}", port).Replace(`{
	auto_https off
}

http://b.example:{port}, http://a.example:{port} {
	schild
	reverse_proxy {backend}
}

http://c.example:{port} {
	schild
	reverse_proxy {backend}
}
`)
	if err := os.WriteFile(filepath.Join(h.Dir, "Caddyfile"), []byte(moved), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := reloadOf(h)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(res.Warnings, "; "); !strings.Contains(got, "settings under websites for a.example") {
		t.Errorf("warnings of the reload: %q, want one that names a.example", got)
	}
	if code, _ := getHost(t, "http://"+h.IngressAddr+"/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "a.example:"+port); code != 403 {
		t.Errorf("a.example as a host of the website b.example: %d, want the block of the gateway state", code)
	}
}
