//go:build !release

package test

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
	"github.com/deutschland-schild/schild/gateway/feature/dashboard/dashboardtest"
	"github.com/deutschland-schild/schild/gateway/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/feature/waf/internal"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/reload_bench"
)

// FEAT-02, FEAT-04 (contracts/website-scope.md sections 3 and 4): the mode of
// a rule repository set for one website in its site block holds on that
// website, on every host of it, and changes no decision on another. A
// website without a mode has the one of the gateway.
func TestRuleRepositoryModeOfOneWebsite(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: withRules(apptest.ThreeWebsites, "a.example", "crs detect", "c.example", "crs off")})
	base := "http://" + h.IngressAddr
	_, port, _ := strings.Cut(h.IngressAddr, ":")
	const attack = "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
	visit := func(host string) int {
		t.Helper()
		code, _ := apptest.GetHost(t, base+attack, host+":"+port)
		return code
	}
	// Detect on a.example, on both of its hosts; off on c.example. The
	// website with the mode of the gateway comes last: its block counts
	// for the client.
	for _, host := range []string{"a.example", "www.a.example", "c.example"} {
		if code := visit(host); code != 200 {
			t.Errorf("%s: %d, want the request passed", host, code)
		}
	}
	if code := visit("b.example"); code != 403 {
		t.Errorf("b.example: %d, want the block of the gateway mode", code)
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
	// The status of a website says its own mode of the CRS; the website
	// with the mode of the gateway has no such reason.
	crsReasons := map[string]string{}
	for _, w := range apptest.ModuleOf[*dashboardtest.DashboardService](h.Gateway).WebsiteList(time.Now()).Websites {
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
	// The repository names the websites with a mode of their own; the
	// other repositories name none.
	h.Login()
	code, body := h.API("GET", "/rule-repositories", nil)
	var list struct {
		Items []struct {
			ID       string `json:"id"`
			Mode     string `json:"mode"`
			Websites []struct {
				Website, Mode, Effect string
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
// instance does not load its rules, and no mode of a website brings them
// back. The request passes with or without this rule; what the test adds is
// that the gateway starts with such a file and names the mode as off.
func TestWebsiteCannotSwitchOnARepositoryTheGatewayHasOff(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: withRules(apptest.ThreeWebsites, "a.example", "crs block"), Rules: "  crs: {mode: \"off\"}\n"})
	_, port, _ := strings.Cut(h.IngressAddr, ":")
	if code, _ := apptest.GetHost(t, "http://"+h.IngressAddr+"/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "a.example:"+port); code != 200 {
		t.Errorf("a.example: %d, want the request passed", code)
	}
	if s := h.Module[*internal.WAFService]().OwnEnforcementModes("a.example").InForce(rules.RepoCRS, h.Module[*internal.WAFService]().EnforcementMode(rules.RepoCRS)); s != rules.EnforcementOff {
		t.Errorf("mode of crs on a.example: %q, want off", s)
	}
	// The view says both: what the website set, and that it does nothing.
	crs, err := h.Module[*internal.WAFService]().Repository(rules.RepoCRS)
	if err != nil || len(crs.Websites) != 1 || crs.Websites[0].Mode != rules.EnforcementBlock || crs.Websites[0].Effect != rules.EffectOff {
		t.Errorf("websites of crs: %+v %v, want a.example with mode block and effect off", crs.Websites, err)
	}
}

// A reload changes the modes of a website with its site block.
func TestReloadChangesTheRulesOfAWebsite(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: apptest.ThreeWebsites})
	h.WaitFor("the ingress of the start runs", func() bool {
		_, err := reload_bench.ReloadOf(h)
		return err == nil
	})
	_, port, _ := strings.Cut(h.IngressAddr, ":")
	visit := func(host string) int {
		t.Helper()
		code, _ := apptest.GetHost(t, "http://"+h.IngressAddr+"/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", host+":"+port)
		return code
	}
	reload := func(caddyfile string) error {
		t.Helper()
		text := strings.NewReplacer("{backend}", strings.TrimPrefix(h.Backend.URL, "http://"), "{port}", port).Replace(caddyfile)
		if err := os.WriteFile(filepath.Join(h.Dir, "Caddyfile"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := reload_bench.ReloadOf(h)
		return err
	}
	if err := reload(withRules(apptest.ThreeWebsites, "a.example", "crs detect")); err != nil {
		t.Fatal(err)
	}
	if code := visit("a.example"); code != 200 {
		t.Errorf("a.example detects after the reload: %d, want the request passed", code)
	}
	// Two that differ for one website are refused, and what runs stays.
	named := strings.Replace(withRules(apptest.ThreeWebsites, "a.example", "crs detect", "b.example", "crs off"), "\tschild {\n", "\tschild {\n\t\tname one\n", 2)
	if err := reload(named); err == nil || !strings.Contains(err.Error(), "module schild.waf: caddyfile: the website one has two different") {
		t.Errorf("two different rules of one website: %v, want them refused", err)
	}
	if code := visit("a.example"); code != 200 {
		t.Errorf("a.example after the refused reload: %d, want the request passed as before", code)
	}
	if err := reload(apptest.ThreeWebsites); err != nil {
		t.Fatal(err)
	}
	if code := visit("a.example"); code != 403 {
		t.Errorf("a.example without a mode of its own: %d, want the block of the gateway mode", code)
	}
}

// withRules is caddyfile with `rules` in the schild of site blocks: the first host of a
// block and its line, in turns.
func withRules(caddyfile string, hostAndLine ...string) string {
	for i := 0; i < len(hostAndLine); i += 2 {
		start := strings.Index(caddyfile, "http://"+hostAndLine[i])
		caddyfile = caddyfile[:start] + strings.Replace(caddyfile[start:], "\tschild\n", "\tschild {\n\t\trules {\n\t\t\t"+hostAndLine[i+1]+"\n\t\t}\n\t}\n", 1)
	}
	return caddyfile
}
