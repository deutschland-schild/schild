//go:build !release

package test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/feature/preflight"
	"github.com/deutschland-schild/schild/gateway/feature/storage"
	"github.com/deutschland-schild/schild/gateway/feature/waf/internal"
	"github.com/deutschland-schild/schild/gateway/feature/waf/ruleset"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
)

const (
	noWAF  = "schild.waf"
	script = "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
)

// TestGatewayWithoutWAF: a build without the module runs. The pages and the commands say that there are no rules, and a
// rule repository the group switches on stops the requests.
func TestGatewayWithoutWAF(t *testing.T) {
	apptest.Parallel(t)
	h := apptest.New(t, apptest.Options{Without: noWAF})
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
	if code, b := h.API("PATCH", "/rule-repositories/crs", map[string]any{"mode": "block"}); code != http.StatusNotFound {
		t.Errorf("a rule mode: %d %s", code, b)
	}
	if code, b := h.API("GET", "/overview", nil); code != http.StatusOK {
		t.Errorf("overview: %d %s", code, b)
	}
	for _, op := range []string{"rules_sync", "rules_reset"} {
		if resp := h.Gateway.Control(t.Context(), host_commands.Request{Op: op, Body: []byte(`{"repository": "local"}`)}); resp.OK || resp.Error == "" {
			t.Errorf("%s: %+v", op, resp)
		}
	}
	if _, err := apptest.CreateRuleException(t.Context(), h.Gateway, shopReq("ARGS:message", "932235")); err == nil {
		t.Error("an exception for a rule that does not run")
	}
}

// TestWAFReportsWhatRuns: the metric says that the CRS runs from the start, and
// the rule list counts what the rules matched.
func TestWAFReportsWhatRuns(t *testing.T) {
	apptest.Parallel(t)
	h := apptest.New(t, apptest.Options{})
	if got := testutil.ToFloat64(apptest.MetricsOf(h.Gateway).BaselineProtection); got != 1 {
		t.Errorf("baseline protection %v, want 1", got)
	}
	if got := h.Visit("GET", script, "203.0.113.5", "", "").StatusCode; got != http.StatusForbidden {
		t.Fatalf("an attack: %d", got)
	}
	w := h.Module[*internal.WAFService]()
	h.WaitFor("the hit in the rule list", func() bool {
		h.Flush()
		d, err := w.Rule(rules.RepoCRS, "941100")
		return err == nil && d.Hits24h > 0
	})
}

// TestReloadOfWAFSettings: a reload that would change a setting of the rules is refused
// and names it, and the rules stay. A default written out is no change.
func TestReloadOfWAFSettings(t *testing.T) {
	apptest.Parallel(t)
	h := apptest.New(t, apptest.Options{})
	with := func(crs string) (*core.ConfigChange, error) {
		waf := strings.Replace(h.AllModuleSettings()["waf"], "{", `{"crs": `+crs+", ", 1)
		return h.Gateway.CheckLoad(t.Context(), h.Settings, nil, apptest.LoadModulesWith(t, caddymodule.Modules(), map[string]string{"waf": waf}))
	}
	if _, err := with(`{"mode": "detect", "paranoia_level": 2}`); err == nil || !strings.Contains(err.Error(), "waf.crs.mode, waf.crs.paranoia_level ") {
		t.Errorf("%v, want a refusal that names both settings", err)
	}
	change, err := with(`{"mode": "block", "paranoia_level": 1}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := change.Apply(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	crs, err := h.Module[*internal.WAFService]().Repository(rules.RepoCRS)
	if err != nil || crs.Mode != rules.EnforcementBlock || crs.ModeSource != author.Config {
		t.Errorf("%+v %v, want the mode of the new config", crs, err)
	}
}

// TestInvalidStoredRules: what an operator or a newer version stored and this one cannot
// use is not applied, and the pages say so. The config counts.
func TestInvalidStoredRules(t *testing.T) {
	apptest.Parallel(t)
	h := apptest.New(t, apptest.Options{})
	if err := apptest.DatabaseOf(h.Gateway).Put(t.Context(), apptest.RulesKey, []byte(`{"crs":{"mode":"perhaps"}}`)); err != nil {
		t.Fatal(err)
	}
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	again := apptest.New(t, apptest.Options{Dir: h.Dir})
	if s := again.Module[*internal.WAFService]().EnforcementMode(rules.RepoCRS); s != rules.EnforcementBlock || !apptest.SettingsDropped(again.Gateway) {
		t.Errorf("mode %q, dropped %v", s, apptest.SettingsDropped(again.Gateway))
	}
	notes := func() []string {
		return preflight.DroppedSettings(t.Context(), apptest.DatabaseOf(again.Gateway), caddymodule.Modules(), h.CaddyfilePath())
	}
	if n := notes(); len(n) != 1 || !strings.Contains(n[0], "NOT applied") || !strings.Contains(n[0], `"perhaps"`) {
		t.Errorf("notes of schild status: %q", n)
	}
	if _, err := again.Module[*internal.WAFService]().SetEnforcementMode(t.Context(), rules.RepoCRS, rules.EnforcementDetect, false, ruleset.Actor{Kind: author.Dashboard}); err != nil {
		t.Fatal(err)
	}
	if n := notes(); apptest.SettingsDropped(again.Gateway) || len(n) != 0 {
		t.Errorf("still reported after a setting was made again: %q", n)
	}
}

// TestRulesOfTheOverlay: a gateway keeps what its operator set with a version before, which
// stored it in the settings overlay. It is taken over once.
func TestRulesOfTheOverlay(t *testing.T) {
	apptest.Parallel(t)
	const overlay = `{"rules":{"crs":{"mode":"detect","paranoia_level":2}},"storage":{"keep_events_days":9}}`
	h := apptest.New(t, apptest.Options{})
	if err := apptest.DatabaseOf(h.Gateway).Put(t.Context(), apptest.OverlayKey, []byte(overlay)); err != nil {
		t.Fatal(err)
	}
	restart := func(want rules.EnforcementMode) *internal.WAFService {
		t.Helper()
		if err := h.Stop(); err != nil {
			t.Fatal(err)
		}
		h = apptest.New(t, apptest.Options{Dir: h.Dir})
		w := h.Module[*internal.WAFService]()
		if s := w.EnforcementMode(rules.RepoCRS); s != want || apptest.SettingsDropped(h.Gateway) || h.Module[storage.Storage]().Retention().EventsDays != 9 {
			t.Fatalf("mode %q, want %q; dropped %v, retention %+v", s, want, apptest.SettingsDropped(h.Gateway), h.Module[storage.Storage]().Retention())
		}
		if old, err := apptest.DatabaseOf(h.Gateway).Get(t.Context(), apptest.OverlayKey); err != nil || string(old) != overlay {
			t.Fatalf("the overlay is another one: %s %v", old, err)
		}
		return w
	}
	w := restart(rules.EnforcementDetect)
	if w.CRSSettings().ParanoiaLevel != 2 {
		t.Errorf("%+v", w.CRSSettings())
	}
	if raw, err := apptest.DatabaseOf(h.Gateway).Get(t.Context(), apptest.RulesKey); err != nil || !apptest.SameJSON(string(raw), `{"crs":{"mode":"detect","paranoia_level":2}}`) {
		t.Errorf("stored: %s %v", raw, err)
	}
	// Taken back, it does not come again from the overlay.
	if _, err := w.SetEnforcementMode(t.Context(), rules.RepoCRS, rules.EnforcementMode{}, true, ruleset.Actor{Kind: author.Dashboard}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.SetCRSSettings(t.Context(), rules.RepoCRS, ruleset.CRSSettings{}); err != nil {
		t.Fatal(err)
	}
	restart(rules.EnforcementBlock)
}
