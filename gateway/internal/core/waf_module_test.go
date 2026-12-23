//go:build !release

package core_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

const (
	noWAF    = "schild.waf"
	rulesOff = "  crs: {state: off}\n  crowdsec: {state: off}\n  local: {state: off}\n"
	script   = "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
)

// TestRulesNeedTheModule: a build without schild.waf does not start with a rule
// repository on, as each is unless schild.yaml says otherwise.
func TestRulesNeedTheModule(t *testing.T) {
	for on, yaml := range map[string]string{
		"rules.crs.state, rules.crowdsec.state, rules.local.state": "",
		"rules.crowdsec.state": "  crs: {state: off}\n  crowdsec: {state: detect, auto_update: false}\n  local: {state: off}\n",
	} {
		h := apptest.New(t, apptest.Options{Without: noWAF, Rules: yaml, NewFails: true})
		if h.NewErr == nil || !strings.Contains(h.NewErr.Error(), "("+on+")") || !strings.Contains(h.NewErr.Error(), noWAF) {
			t.Errorf("%v, want an error that names %s and the module", h.NewErr, on)
		}
	}
}

// TestGatewayWithoutWAF: with every rule repository off a build without the
// module runs. The pages and the commands say that there are no rules, and a
// rule repository the group switches on stops the requests.
func TestGatewayWithoutWAF(t *testing.T) {
	core.Parallel(t)
	h := apptest.New(t, apptest.Options{Without: noWAF, Rules: rulesOff})
	h.Login()
	status := func() int { return h.Visit("GET", script, "203.0.113.5", "", "").StatusCode }
	if got := status(); got != http.StatusOK {
		t.Fatalf("a request without rules: %d", got)
	}
	for _, path := range []string{"/rule-repositories", "/rule-repositories/crs"} {
		if code, b := h.API("GET", path, nil); code != http.StatusNotFound {
			t.Errorf("GET %s: %d %s", path, code, b)
		}
	}
	if code, b := h.API("PATCH", "/rule-repositories/crs", map[string]any{"state": "block"}); code != http.StatusNotFound {
		t.Errorf("a rule state: %d %s", code, b)
	}
	if code, b := h.API("GET", "/overview", nil); code != http.StatusOK {
		t.Errorf("overview: %d %s", code, b)
	}
	for _, op := range []string{host_commands.OpRulesSync, host_commands.OpRulesReset} {
		if resp := h.Gateway.Control(t.Context(), host_commands.Request{Op: op, Repository: "local"}); resp.OK || resp.Error == "" {
			t.Errorf("%s: %+v", op, resp)
		}
	}
	if _, err := h.Gateway.CreateRuleException(t.Context(), shopReq("ARGS:message", "932235")); err == nil {
		t.Error("an exception for a rule that does not run")
	}
	// What the group shares is written like a switch in the dashboard.
	for state, want := range map[string]int{"detect": http.StatusServiceUnavailable, "off": http.StatusOK} {
		if err := h.Gateway.SetRuleState(t.Context(), "crs", state, false, ruleset.Owner{}); err != nil {
			t.Fatal(err)
		}
		if got := status(); got != want {
			t.Errorf("crs %s without the module: %d, want %d", state, got, want)
		}
	}
}

// TestWAFReportsWhatRuns: the metric says that the CRS runs from the start, and
// the rule list counts what the rules matched.
func TestWAFReportsWhatRuns(t *testing.T) {
	core.Parallel(t)
	h := apptest.New(t, apptest.Options{})
	if got := testutil.ToFloat64(h.Gateway.Metrics.BaselineProtection); got != 1 {
		t.Errorf("baseline protection %v, want 1", got)
	}
	if got := h.Visit("GET", script, "203.0.113.5", "", "").StatusCode; got != http.StatusForbidden {
		t.Fatalf("an attack: %d", got)
	}
	w := apptest.Module[*impl.WAFService](h)
	h.WaitFor("the hit in the rule list", func() bool {
		h.Flush()
		d, err := w.Rule("crs", "941100")
		return err == nil && d.Hits24h > 0
	})
}
