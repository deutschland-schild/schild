//go:build !release

package app_test

import (
	"context"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/store"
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

// D110 (MVP-34, contracts/website-scope.md sections 3 and 4): the state of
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
		rows, _, err := h.App.Store.ListEvents(ctx, store.EventFilter{Outcome: outcome}, 0, 20)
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
}

// A repository the gateway has off is off on every website: the one WAF
// instance does not load its rules, and no state of a website brings them
// back.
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
	if s := h.App.Config().RuleState("a.example", "crs"); s != "off" {
		t.Errorf("state of crs on a.example: %q, want off", s)
	}
}
