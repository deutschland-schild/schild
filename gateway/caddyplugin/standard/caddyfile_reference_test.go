package standard_test

import (
	"encoding"
	"encoding/json"
	"maps"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig"

	"github.com/deutschland-schild/schild/contract/audit"
	waf_config "github.com/deutschland-schild/schild/gateway/feature/waf/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
	"github.com/deutschland-schild/schild/gateway/internal/lib/caddyfile_settings"
)

// referencePage has every setting: a Caddyfile with the defaults, and a table for each block. A
// line that is off by default is a comment in it. The website makes both clickable
// (site/app/utils/caddyfileReference.ts).
const referencePage = "../../../docs/gateway/05-caddyfile.md"

// notInReference are settings the page leaves out, with the reason.
var notInReference = map[string]string{
	"server_check.agents": "app servers with schild-agent are not part of this version (ADR-0012)",
}

// settingsOfAWebsite stand in a site block. The directive reads them itself, without a struct.
var settingsOfAWebsite = []string{"website.schild", "website.name", "website.waf", "website.waf.crs", "website.waf.crowdsec", "website.waf.local"}

// documented is a setting as the page shows it or as the code has it: whether people can change
// it in the dashboard, and whether the names below it are free.
type documented struct{ dashboard, freeNames bool }

func TestReferenceHasEverySetting(t *testing.T) {
	inCode := map[string]documented{}
	settingsBelow("", reflect.TypeFor[gateway_settings.GatewaySettings](), inCode)
	for id, factory := range caddymodule.Modules() {
		name := strings.TrimPrefix(id, "schild.")
		module := reflect.TypeOf(factory).Elem()
		before := len(inCode)
		settingsBelow(name+".", module, inCode)
		if len(inCode) > before || takesArguments(module) {
			inCode[name] = documented{}
		}
	}
	for _, path := range settingsOfAWebsite {
		inCode[path] = documented{}
	}

	page := readReference(t)
	inTables := tablesOf(t, page)
	inCaddyfile := map[string]bool{}
	for path := range pathsOf(uncommented(caddyfileOf(t, page))) {
		if !hasFreeName(path, inCode) {
			inCaddyfile[path] = true
		}
	}
	for path, setting := range inCode {
		row, ok := inTables[path]
		if !ok {
			t.Errorf("%s is in no table", path)
		} else if row.dashboard != setting.dashboard {
			t.Errorf("%s: the table says %v for the dashboard, the code %v", path, row.dashboard, setting.dashboard)
		}
		if !inCaddyfile[path] {
			t.Errorf("%s is not in the Caddyfile", path)
		}
	}
	for path := range inTables {
		if _, ok := inCode[path]; !ok {
			t.Errorf("the tables have %s, and there is no such setting", path)
		}
	}
	for path := range inCaddyfile {
		if _, ok := inCode[path]; !ok {
			t.Errorf("the Caddyfile has %s, and there is no such setting", path)
		}
	}
}

// The lines that are no comment change nothing: they are the defaults. Not covered are the
// thresholds of the scenarios and detectors and the days of the storage, which their features
// fill in while they run.
func TestReferenceShowsTheDefaults(t *testing.T) {
	written := adaptedModules(t, caddyfileOf(t, readReference(t)))
	for id, factory := range caddymodule.Modules() {
		settings, ok := written[strings.TrimPrefix(id, "schild.")]
		if !ok {
			continue
		}
		module := reflect.TypeOf(factory).Elem()
		shown, standard := reflect.New(module), reflect.New(module)
		if err := json.Unmarshal(settings, shown.Interface()); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		for _, m := range []reflect.Value{shown, standard} {
			if d, ok := m.Interface().(interface{ SetDefaults() }); ok {
				d.SetDefaults()
			}
		}
		if c, ok := shown.Interface().(interface{ Check() error }); ok {
			if err := c.Check(); err != nil {
				t.Errorf("%s: %v", id, err)
			}
		}
		forgetWhatHasNoDefaultHere(shown.Elem(), standard.Elem())
		got, want := asJSON(t, shown.Interface()), asJSON(t, standard.Interface())
		switch id {
		case "schild.audit_log": // no line is the same as the default
			want = strings.Replace(want, "{}", `{"keep":"365d"}`, 1)
			if audit.DefaultKeepDays != 365 {
				t.Errorf("the default of audit_log.keep is %d days", audit.DefaultKeepDays)
			}
		case "schild.monitoring": // the block switches on what is on without it
			want = strings.Replace(want, `"requests":{"enabled":null`, `"requests":{"enabled":true`, 1)
		}
		if got != want {
			t.Errorf("%s: the page shows\n%s\nand the defaults are\n%s", id, got, want)
		}
	}

	var shown, standard waf_config.WAFConfig
	if err := json.Unmarshal(written["waf"], &shown); err != nil {
		t.Fatal(err)
	}
	shown.SetDefaults()
	standard.SetDefaults()
	if got, want := asJSON(t, shown.With(waf_config.WAFRuntimeConfig{})), asJSON(t, standard.With(waf_config.WAFRuntimeConfig{})); got != want {
		t.Errorf("waf: the page shows\n%s\nand the defaults are\n%s", got, want)
	}
}

// The examples in the comments work too. The export and the geo database have ways to sign in
// that exclude each other, so there only the spelling is checked.
func TestReferenceExamplesAreValid(t *testing.T) {
	written := adaptedModules(t, uncommented(caddyfileOf(t, readReference(t))))
	for id, factory := range caddymodule.Modules() {
		settings, ok := written[strings.TrimPrefix(id, "schild.")]
		if !ok || id == "schild.export" || id == "schild.geo" {
			continue
		}
		module := reflect.New(reflect.TypeOf(factory).Elem()).Interface()
		if err := json.Unmarshal(settings, module); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if d, ok := module.(interface{ SetDefaults() }); ok {
			d.SetDefaults()
		}
		if c, ok := module.(interface{ Check() error }); ok {
			if err := c.Check(); err != nil {
				t.Errorf("%s: %v", id, err)
			}
		}
	}
}

// The page "Was gilt wo" lists what caddyfile_settings.List gives of each module, and these four
// of the gateway itself (feature/settings_introspection).
func TestEverySettingOfTheReferenceIsListed(t *testing.T) {
	text := uncommented(caddyfileOf(t, readReference(t)))
	listed := [][]string{{"profile"}, {"node_name"}, {"data_dir"}, {"health"}}
	for name, settings := range adaptedModules(t, text) {
		module := reflect.New(reflect.TypeOf(caddymodule.Modules()["schild."+name]).Elem())
		if err := json.Unmarshal(settings, module.Interface()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, one := range caddyfile_settings.List(module, settings) {
			listed = append(listed, strings.Split(name+"."+one.Path, "."))
		}
	}
	for path := range pathsOf(text) {
		if strings.HasPrefix(path, "website.") { // the handlers of the websites, tested in the module
			continue
		}
		// The list has the names people chose too: behaviour.scenario.path_probing.count.
		if !slices.ContainsFunc(listed, func(one []string) bool { return hasInOrder(one, strings.Split(path, ".")) }) {
			t.Errorf("%s is not in the list", path)
		}
	}
}

func hasInOrder(all, words []string) bool {
	for _, word := range all {
		if len(words) > 0 && word == words[0] {
			words = words[1:]
		}
	}
	return len(words) == 0
}

// hasFreeName reports whether path lies below a setting whose names the operator chooses.
func hasFreeName(path string, inCode map[string]documented) bool {
	for name, setting := range inCode {
		if setting.freeNames && strings.HasPrefix(path, name+".") {
			return true
		}
	}
	return false
}

func readReference(t *testing.T) string {
	t.Helper()
	page, err := os.ReadFile(referencePage)
	if err != nil {
		t.Fatal(err)
	}
	return string(page)
}

func caddyfileOf(t *testing.T, page string) string {
	t.Helper()
	_, rest, _ := strings.Cut(page, "\n```caddyfile\n")
	text, _, ok := strings.Cut(rest, "\n```\n")
	if !ok {
		t.Fatal("the page has no Caddyfile")
	}
	return text
}

var row = regexp.MustCompile("(?m)^\\| `([^`]+)` \\| .+ \\| .+ \\| (ja|nein) \\|$")

func tablesOf(t *testing.T, page string) map[string]documented {
	t.Helper()
	rows := map[string]documented{}
	for _, m := range row.FindAllStringSubmatch(page, -1) {
		if _, twice := rows[m[1]]; twice {
			t.Errorf("%s is in the tables twice", m[1])
		}
		rows[m[1]] = documented{dashboard: m[2] == "ja"}
	}
	return rows
}

var commentedLine = regexp.MustCompile(`(?m)^(\t*)# `)

func uncommented(text string) string { return commentedLine.ReplaceAllString(text, "$1") }

// pathsOf are the settings in a Caddyfile by the names of their blocks: waf.crs.mode.
func pathsOf(text string) map[string]bool {
	paths := map[string]bool{}
	var blocks []string
	for line := range strings.Lines(text) {
		line, _, _ = strings.Cut(line, "  # ")
		words := strings.Fields(line)
		switch {
		case len(words) == 0:
			continue
		case words[0] == "}":
			blocks = blocks[:len(blocks)-1]
			continue
		}
		here := append(slices.Clone(blocks), words[0])
		global := here[0] == "{"
		switch {
		case global && len(here) > 2:
			paths[strings.Join(here[2:], ".")] = true
		case !global && len(here) == 2 && here[1] == "schild":
			paths["website.schild"] = true
		case !global && len(here) > 2:
			paths["website."+strings.Join(here[2:], ".")] = true
		}
		if words[len(words)-1] == "{" {
			blocks = here
		}
	}
	return paths
}

// settingsBelow adds the settings of a struct as a Caddyfile names them. What stands behind the
// name of a block belongs to the block.
func settingsBelow(prefix string, t reflect.Type, all map[string]documented) {
	for f := range t.Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if f.Anonymous && name == "" {
			settingsBelow(prefix, f.Type, all)
			continue
		}
		words := strings.Split(f.Tag.Get("caddyfile"), ",")
		if name == "" || name == "-" || !f.IsExported() || slices.Contains(words, "-") || slices.Contains(words, "argument") || slices.Contains(words, "switch") {
			continue
		}
		each := false
		for _, word := range words {
			if one, ok := strings.CutPrefix(word, "each="); ok {
				name, each = one, true
			}
		}
		path := prefix + name
		if notInReference[path] != "" {
			continue
		}
		typ := f.Type
		for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice {
			typ = typ.Elem()
		}
		all[path] = documented{dashboard: slices.Contains(words, "dashboard"), freeNames: typ.Kind() == reflect.Map && !each}
		switch {
		case typ.Kind() != reflect.Struct || readsItself(typ):
		case each && f.Type.Kind() == reflect.Struct: // each field is one of them
			for one := range typ.Fields() {
				settingsBelow(path+".", one.Type, all)
			}
		default:
			settingsBelow(path+".", typ, all)
		}
	}
}

func takesArguments(t reflect.Type) bool {
	for f := range t.Fields() {
		if words := f.Tag.Get("caddyfile"); strings.Contains(words, "argument") || strings.Contains(words, "switch") || f.Anonymous && f.Type.Kind() == reflect.Struct && takesArguments(f.Type) {
			return true
		}
	}
	return false
}

func readsItself(t reflect.Type) bool {
	p := reflect.PointerTo(t)
	return p.Implements(reflect.TypeFor[json.Unmarshaler]()) || p.Implements(reflect.TypeFor[encoding.TextUnmarshaler]())
}

// forgetWhatHasNoDefaultHere clears each setting of the dashboard in shown for which standard
// has no value: the feature fills it in later.
func forgetWhatHasNoDefaultHere(shown, standard reflect.Value) {
	if shown.Kind() != reflect.Struct || readsItself(shown.Type()) {
		return
	}
	for i := range shown.NumField() {
		f := shown.Type().Field(i)
		switch {
		case !f.IsExported():
		case strings.Contains(f.Tag.Get("caddyfile"), "dashboard") && standard.Field(i).IsZero():
			shown.Field(i).SetZero()
		default:
			forgetWhatHasNoDefaultHere(shown.Field(i), standard.Field(i))
		}
	}
}

func adaptedModules(t *testing.T, text string) map[string]json.RawMessage {
	t.Helper()
	cfg, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(text), nil)
	if err != nil {
		t.Fatal(err)
	}
	modules := modulesOf(t, cfg)
	if len(modules) == 0 {
		t.Fatalf("no modules, only %v", slices.Collect(maps.Keys(modules)))
	}
	return modules
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
