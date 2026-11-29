package websites

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/deutschland-schild/schild/contract/schema"
)

// website-scope.md section 2: the keys of schild.yaml a website may hold.
// Everything below one of them has scope website too.
var websiteKeys = []string{
	"allowlist",
	"behaviour.preset_limit_modes",
	"behaviour.preset_limits",
	"behaviour.presets",
	"behaviour.rate_limits",
	"behaviour.scenarios",
	"rules.crowdsec.disabled_rules",
	"rules.crowdsec.state",
	"rules.crs.disabled_rules",
	"rules.crs.inbound_anomaly_threshold",
	"rules.crs.state",
	"rules.local.disabled_rules",
	"rules.local.state",
	"websites",
}

func TestEveryKeyOfTheConfigurationHasAScope(t *testing.T) {
	all := Settings()
	if len(all) < 150 {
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
	if err := json.Unmarshal(schema.Files()[schema.ConfigSite+".schema.json"], &doc); err != nil {
		t.Fatal(err)
	}
	props := doc["properties"].(map[string]any)
	delete(props["retention"].(map[string]any), "x-scope")
	props["new_section"] = map[string]any{"type": "object", "properties": map[string]any{"key": map[string]any{"type": "string"}}}
	var without []string
	for _, s := range settingsIn(doc) {
		if s.Scope == "" {
			without = append(without, s.Path)
		}
	}
	want := []string{"new_section", "new_section.key", "retention", "retention.events_days", "retention.max_size_mb", "retention.raw_ip_days", "retention.summaries_days"}
	if !slices.Equal(without, want) {
		t.Errorf("keys without a scope:\n got %v\nwant %v", without, want)
	}
}

func TestTheKindsOfWebsiteKeys(t *testing.T) {
	for path, want := range map[string]string{
		"allowlist":                                 KindItems,
		"behaviour.rate_limits":                     KindItems,
		"rules.crs.disabled_rules":                  KindUnion,
		"behaviour.presets":                         KindValue,
		"behaviour.scenarios.waf_repeat":            KindObject,
		"behaviour.preset_limit_modes.preset-x":     KindValue,
		"behaviour.scenarios.waf_repeat.thresholds": KindObject,
	} {
		s, ok := SettingOf(path)
		if !ok || s.Kind != want || s.Scope != ScopeWebsite {
			t.Errorf("%s: %+v %v, want kind %s of scope website", path, s, ok, want)
		}
	}
}
