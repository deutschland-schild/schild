package websites

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/schema"
)

// website-scope.md section 2: the settings a website may hold.
// Everything below one of them has scope website too.
var websiteKeys = []string{
	"rules.crowdsec.disabled_rules",
	"rules.crowdsec.state",
	"rules.crs.disabled_rules",
	"rules.crs.inbound_anomaly_threshold",
	"rules.crs.state",
	"rules.local.disabled_rules",
	"rules.local.state",
}

func TestEveryKeyOfTheConfigurationHasAScope(t *testing.T) {
	all := Settings()
	if len(all) < 40 {
		t.Fatalf("%d keys: the schema was not read", len(all))
	}
	var website []string
	for _, s := range all {
		switch s.Scope {
		case ScopeGateway:
		case ScopeWebsite:
			if !slices.ContainsFunc(websiteKeys, func(k string) bool { return Locked(s.Path, []string{k}) }) {
				t.Errorf("%s has scope website and is not in the list of website-scope.md section 2", s.Path)
			}
			if slices.Contains(websiteKeys, s.Path) {
				website = append(website, s.Path)
			}
		default:
			t.Errorf("%s has no scope: set x-scope on it or on a key above it", s.Path)
		}
	}
	if !slices.Equal(website, websiteKeys) {
		t.Errorf("keys of scope website:\n got %v\nwant %v", website, websiteKeys)
	}
}

func TestAKeyWithoutAScopeIsFound(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(schema.Files()[schema.Settings+".schema.json"], &doc); err != nil {
		t.Fatal(err)
	}
	props := doc["properties"].(map[string]any)
	delete(doc, "x-scope")
	doc["properties"] = map[string]any{"data_dir": props["data_dir"], "rules": props["rules"]}
	props = doc["properties"].(map[string]any)
	props["new_section"] = map[string]any{"type": "object", "properties": map[string]any{"key": map[string]any{"type": "string"}}}
	var without []string
	for _, s := range settingsIn(doc) {
		if s.Scope == "" && !strings.HasPrefix(s.Path, "rules") {
			without = append(without, s.Path)
		}
	}
	want := []string{"data_dir", "new_section", "new_section.key"}
	if !slices.Equal(without, want) {
		t.Errorf("keys without a scope:\n got %v\nwant %v", without, want)
	}
}

func TestTheKindsOfWebsiteKeys(t *testing.T) {
	for path, want := range map[string]string{
		"rules.crs.disabled_rules": KindUnion,
		"rules.crs.state":          KindValue,
	} {
		s, ok := SettingOf(path)
		if !ok || s.Kind != want || s.Scope != ScopeWebsite {
			t.Errorf("%s: %+v %v, want kind %s of scope website", path, s, ok, want)
		}
	}
}
