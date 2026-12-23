//go:build !release

package core_test

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/caddyplugin"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

const (
	noWAF  = "schild.waf"
	script = "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
)

// TestRulesNeedTheModule: a build without schild.waf inspects nothing, so it starts only
// when its config lists the modules and so leaves this one out on purpose.
func TestRulesNeedTheModule(t *testing.T) {
	h := apptest.New(t, apptest.Options{Without: noWAF, NewFails: true})
	if h.NewErr == nil || !strings.Contains(h.NewErr.Error(), "apps.schild.modules") || !strings.Contains(h.NewErr.Error(), noWAF) {
		t.Errorf("%v, want an error that names the module and the list", h.NewErr)
	}
}

// TestStoredRulesNeedTheModule: a repository switched on in the dashboard stops a later
// build without the module, even when its config leaves the module out on purpose.
func TestStoredRulesNeedTheModule(t *testing.T) {
	h := apptest.New(t, apptest.Options{})
	if _, err := apptest.Module[*impl.WAFService](h).SetState(t.Context(), rules.RepoCRS, rules.StateDetect, false, ruleset.Actor{Kind: "dashboard"}); err != nil {
		t.Fatal(err)
	}
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	again := apptest.New(t, apptest.Options{Dir: h.Dir, Without: noWAF, ListsModules: true, NewFails: true})
	if again.NewErr == nil || !strings.Contains(again.NewErr.Error(), "(crs)") || !strings.Contains(again.NewErr.Error(), noWAF) {
		t.Fatalf("%v, want an error that names crs and the module", again.NewErr)
	}
}

// TestGatewayWithoutWAF: a gateway whose config leaves the module out runs. The pages and the commands say that there are no rules, and a
// rule repository the group switches on stops the requests.
func TestGatewayWithoutWAF(t *testing.T) {
	core.Parallel(t)
	h := apptest.New(t, apptest.Options{Without: noWAF, ListsModules: true})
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
	// The group shares what its dashboards switch.
	for state, want := range map[string]int{"detect": http.StatusServiceUnavailable, "off": http.StatusOK} {
		if err := h.Gateway.TakeRulesOfGroup(t.Context(), `{"crs":{"state":"`+state+`"}}`); err != nil {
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
		d, err := w.Rule(rules.RepoCRS, "941100")
		return err == nil && d.Hits24h > 0
	})
}

// TestReloadOfWAFSettings: a reload that would change a setting of the rules is refused
// and names it, and the rules stay. A default written out is no change.
func TestReloadOfWAFSettings(t *testing.T) {
	core.Parallel(t)
	h := apptest.New(t, apptest.Options{})
	path, text := siteFile(t, h)
	with := func(crs string) (*core.SiteChange, error) {
		waf := strings.Replace(h.AllModuleSettings()["waf"], "{", `{"crs": `+crs+", ", 1)
		return h.Gateway.CheckLoad(t.Context(), path, []byte(text), nil, false, apptest.LoadModulesWith(t, caddyplugin.Modules(), map[string]string{"waf": waf}))
	}
	if _, err := with(`{"state": "detect", "paranoia_level": 2}`); err == nil || !strings.Contains(err.Error(), "apps.schild.modules.waf.crs.paranoia_level, apps.schild.modules.waf.crs.state ") {
		t.Errorf("%v, want a refusal that names both settings", err)
	}
	change, err := with(`{"state": "block", "paranoia_level": 1}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := change.Apply(t.Context()); err != nil {
		t.Fatal(err)
	}
	crs, err := apptest.Module[*impl.WAFService](h).Repository(rules.RepoCRS)
	if err != nil || crs.State != rules.StateBlock || crs.StateSource != "config" {
		t.Errorf("%+v %v, want the state of the new config", crs, err)
	}
}

// TestInvalidStoredRules: what an operator or a newer version stored and this one cannot
// use is not applied, and the pages say so. The config counts.
func TestInvalidStoredRules(t *testing.T) {
	core.Parallel(t)
	h := apptest.New(t, apptest.Options{})
	if err := h.Gateway.Store.Put(t.Context(), core.RulesKey, []byte(`{"crs":{"state":"perhaps"}}`)); err != nil {
		t.Fatal(err)
	}
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	again := apptest.New(t, apptest.Options{Dir: h.Dir})
	if s := apptest.Module[*impl.WAFService](again).State(rules.RepoCRS); s != rules.StateBlock || !again.Gateway.SettingsDropped() {
		t.Errorf("state %q, dropped %v", s, again.Gateway.SettingsDropped())
	}
	notes := func() []string {
		return core.DroppedSettings(t.Context(), again.Gateway.Store, map[string]any{}, filepath.Join(h.Dir, "schild.yaml"))
	}
	if n := notes(); len(n) != 1 || !strings.Contains(n[0], "NOT applied") || !strings.Contains(n[0], `"perhaps"`) {
		t.Errorf("notes of schild status: %q", n)
	}
	if _, err := apptest.Module[*impl.WAFService](again).SetState(t.Context(), rules.RepoCRS, rules.StateDetect, false, ruleset.Actor{Kind: "dashboard"}); err != nil {
		t.Fatal(err)
	}
	if n := notes(); again.Gateway.SettingsDropped() || len(n) != 0 {
		t.Errorf("still reported after a setting was made again: %q", n)
	}
}

// TestRulesOfTheOverlay: a gateway keeps what its operator set with a version before, which
// stored it in the settings overlay. It is taken over once.
func TestRulesOfTheOverlay(t *testing.T) {
	core.Parallel(t)
	const overlay = `{"rules":{"crs":{"state":"detect","paranoia_level":2}},"retention":{"events_days":9}}`
	h := apptest.New(t, apptest.Options{})
	if err := h.Gateway.Store.Put(t.Context(), core.OverlayKey, []byte(overlay)); err != nil {
		t.Fatal(err)
	}
	restart := func(want rules.State) *impl.WAFService {
		t.Helper()
		if err := h.Stop(); err != nil {
			t.Fatal(err)
		}
		h = apptest.New(t, apptest.Options{Dir: h.Dir})
		w := apptest.Module[*impl.WAFService](h)
		if s := w.State(rules.RepoCRS); s != want || h.Gateway.SettingsDropped() || h.Gateway.Config().Retention.EventsDays != 9 {
			t.Fatalf("state %q, want %q; dropped %v, retention %+v", s, want, h.Gateway.SettingsDropped(), h.Gateway.Config().Retention)
		}
		if old, err := h.Gateway.Store.Get(t.Context(), core.OverlayKey); err != nil || string(old) != overlay {
			t.Fatalf("the overlay is another one: %s %v", old, err)
		}
		return w
	}
	w := restart(rules.StateDetect)
	if w.CRSSettings().ParanoiaLevel != 2 {
		t.Errorf("%+v", w.CRSSettings())
	}
	if raw, err := h.Gateway.Store.Get(t.Context(), core.RulesKey); err != nil || !sameJSON(string(raw), `{"crs":{"state":"detect","paranoia_level":2}}`) {
		t.Errorf("stored: %s %v", raw, err)
	}
	// Taken back, it does not come again from the overlay.
	if _, err := w.SetState(t.Context(), rules.RepoCRS, rules.State{}, true, ruleset.Actor{Kind: "dashboard"}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.SetCRSSettings(t.Context(), rules.RepoCRS, ruleset.CRSSettings{}); err != nil {
		t.Fatal(err)
	}
	restart(rules.StateBlock)
}
