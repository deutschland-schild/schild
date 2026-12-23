package websites

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/schema"
)

// Draft (D110, MVP-34, website-scope.md): which settings hold for one
// website and which list decides about a client. Pure functions; the gateway
// of this version does not call them yet.

// SchemaScope is the input schema of the website-scope vectors.
const SchemaScope = "website-scope"

// The scopes of a key of schild.yaml (x-scope in config/schild.schema.json)
// are ScopeGateway and ScopeWebsite.

// Kinds of a key of schild.yaml.
const (
	KindObject = "object" // holds further keys
	KindValue  = "value"  // one value: the first set layer holds
	KindUnion  = "union"  // a list that adds to the list of the gateway
	KindItems  = "items"  // a list whose items name their website themselves
)

// SettingsBlock is the key of schild.yaml that holds the settings of single
// websites, by website id.
const SettingsBlock = "websites"

// Setting is the scope and the kind of one key of schild.yaml.
type Setting struct {
	Path  string `json:"-"`
	Scope string `json:"scope"`
	Kind  string `json:"kind"`
}

var (
	configOnce    sync.Once
	configDoc     map[string]any
	configLoadErr error
)

func configSchema() (map[string]any, error) {
	configOnce.Do(func() {
		b, ok := schema.Files()[schema.ConfigSite+".schema.json"]
		if !ok {
			configLoadErr = fmt.Errorf("websites: schema %s is not embedded", schema.ConfigSite)
			return
		}
		if configLoadErr = json.Unmarshal(b, &configDoc); configLoadErr == nil {
			addModuleSettings(configDoc)
		}
	})
	return configDoc, configLoadErr
}

// addModuleSettings adds the settings that lie with a module (x-modules) as sections. A
// website holds them under the same paths as before they moved.
func addModuleSettings(doc map[string]any) {
	modules, _ := doc["x-modules"].(map[string]any)
	props, _ := doc["properties"].(map[string]any)
	for name, section := range modules {
		if node, ok := section.(map[string]any); ok {
			props[name] = node
		}
	}
}

// deref follows a reference into $defs of the same file. A reference to
// another file is a value and stays as it is.
func deref(doc, node map[string]any) map[string]any {
	ref, _ := node["$ref"].(string)
	if !strings.HasPrefix(ref, "#/$defs/") {
		return node
	}
	defs, _ := doc["$defs"].(map[string]any)
	def, _ := defs[strings.TrimPrefix(ref, "#/$defs/")].(map[string]any)
	if def == nil {
		return node
	}
	return def
}

func scopeOf(node map[string]any, above string) string {
	if s, ok := node["x-scope"].(string); ok {
		return s
	}
	return above
}

// below returns the schema of key under node: a named property, or the
// schema of every key of a map.
func below(node map[string]any, key string) map[string]any {
	if props, ok := node["properties"].(map[string]any); ok {
		if p, ok := props[key].(map[string]any); ok {
			return p
		}
	}
	anyKey, _ := node["additionalProperties"].(map[string]any)
	return anyKey
}

func kindOf(doc, node map[string]any, path string) string {
	if _, ok := node["properties"].(map[string]any); ok {
		return KindObject
	}
	if _, ok := node["additionalProperties"].(map[string]any); ok {
		return KindObject
	}
	if items, ok := node["items"].(map[string]any); ok {
		if _, ok := deref(doc, items)["properties"].(map[string]any); ok {
			return KindItems
		}
		if path == "disabled_rules" || strings.HasSuffix(path, ".disabled_rules") {
			return KindUnion
		}
	}
	return KindValue
}

func settingIn(doc map[string]any, path string) (Setting, bool) {
	// The block websites holds the values of single websites. A key below it
	// is named by its path in the settings of the gateway.
	if strings.HasPrefix(path, SettingsBlock+".") {
		return Setting{}, false
	}
	node, scope := doc, scopeOf(doc, "")
	for _, key := range strings.Split(path, ".") {
		next := below(node, key)
		if next == nil {
			return Setting{}, false
		}
		scope = scopeOf(next, scope)
		node = deref(doc, next)
		scope = scopeOf(node, scope)
	}
	return Setting{Path: path, Scope: scope, Kind: kindOf(doc, node, path)}, true
}

// SettingOf returns the scope and kind of a key of schild.yaml, named by its
// keys joined with a dot (rules.crs.state). ok is false for a key that neither
// schild.yaml nor a module has.
func SettingOf(path string) (Setting, bool) {
	doc, err := configSchema()
	if err != nil {
		return Setting{}, false
	}
	return settingIn(doc, path)
}

func settingsIn(doc map[string]any) []Setting {
	var out []Setting
	var walk func(node map[string]any, prefix, scope string)
	walk = func(node map[string]any, prefix, scope string) {
		props, _ := node["properties"].(map[string]any)
		keys := make([]string, 0, len(props))
		for k := range props {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p, _ := props[k].(map[string]any)
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			s := scopeOf(p, scope)
			n := deref(doc, p)
			s = scopeOf(n, s)
			out = append(out, Setting{Path: path, Scope: s, Kind: kindOf(doc, n, path)})
			if path == SettingsBlock {
				continue
			}
			walk(n, path, s)
		}
	}
	walk(doc, "", scopeOf(doc, ""))
	return out
}

// Settings lists every named key of schild.yaml with its scope and kind, in
// the order of their paths. The keys of a map (behaviour.preset_limit_modes)
// have no name and are not listed.
func Settings() []Setting {
	doc, err := configSchema()
	if err != nil {
		return nil
	}
	return settingsIn(doc)
}

// Layers of a website value, first match first (section 3).
const (
	FromWebsiteRuntime = "website_runtime"
	FromWebsiteFile    = "website_file"
	FromGatewayRuntime = "gateway_runtime"
	FromGatewayFile    = "gateway_file"
	FromDefault        = "default"
	FromUnion          = "union"
	FromNone           = "none"
)

// LayerOrder is the order in which the layers of a value are asked.
var LayerOrder = []string{FromWebsiteRuntime, FromWebsiteFile, FromGatewayRuntime, FromGatewayFile, FromDefault}

// Held is the value that holds for one website.
type Held struct {
	Value     any    `json:"value,omitempty"`
	From      string `json:"from"`
	Inherited bool   `json:"inherited"`
	Locked    bool   `json:"locked"`
}

func websiteLayer(name string) bool {
	return name == FromWebsiteRuntime || name == FromWebsiteFile
}

// Value returns which value holds for a website. layers maps the name of a
// layer to its value; a layer that is not in the map is not set. With locked
// the value set for the website at runtime does not hold. For kind union the
// value is the sorted list of every item of every layer that holds, and each
// layer has to be a list of texts.
func Value(kind string, locked bool, layers map[string]any) (Held, error) {
	h := Held{From: FromNone, Inherited: true, Locked: locked}
	holds := func(name string) (any, bool) {
		v, ok := layers[name]
		return v, ok && !(locked && name == FromWebsiteRuntime)
	}
	switch kind {
	case KindValue:
		for _, name := range LayerOrder {
			if v, ok := holds(name); ok {
				h.Value, h.From, h.Inherited = v, name, !websiteLayer(name)
				return h, nil
			}
		}
		return h, nil
	case KindUnion:
		seen, all := map[string]bool{}, []string{}
		for _, name := range LayerOrder {
			v, ok := layers[name]
			if !ok {
				continue
			}
			list, isList := v.([]any)
			if !isList {
				return Held{}, schemaErr("%s: a list is expected", name)
			}
			for _, x := range list {
				s, isText := x.(string)
				if !isText {
					return Held{}, schemaErr("%s: a list of texts is expected", name)
				}
				if _, ok := holds(name); ok && !seen[s] {
					seen[s] = true
					all = append(all, s)
				}
			}
			if _, ok := holds(name); ok {
				h.From = FromUnion
				if websiteLayer(name) {
					h.Inherited = false
				}
			}
		}
		if h.From == FromUnion {
			sort.Strings(all)
			h.Value = all
		}
		return h, nil
	}
	return Held{}, schemaErr("kind %s has no website value", kind)
}

// Codes of a refused call that sets a website value.
const (
	CodeUnknownSetting    = "unknown_setting"
	CodeNotWebsiteSetting = "not_website_setting"
	CodeLocked            = "locked"
)

// SetAnswer is the answer to a call that sets or clears a website value.
type SetAnswer struct {
	Status int    `json:"status"`
	Code   string `json:"code,omitempty"`
}

// Locked reports whether path, or a path above it, is in the list.
func Locked(path string, locked []string) bool {
	for _, l := range locked {
		if path == l || strings.HasPrefix(path, l+".") {
			return true
		}
	}
	return false
}

// CheckSet decides whether a call at runtime may set a website value at
// path, or with clear take it away. A lock never refuses a call that takes a
// value away.
func CheckSet(path string, clear bool, locked []string) SetAnswer {
	s, ok := SettingOf(path)
	if !ok {
		return SetAnswer{Status: 422, Code: CodeUnknownSetting}
	}
	if s.Scope != ScopeWebsite || (s.Kind != KindValue && s.Kind != KindUnion) {
		return SetAnswer{Status: 422, Code: CodeNotWebsiteSetting}
	}
	if !clear && Locked(path, locked) {
		return SetAnswer{Status: 409, Code: CodeLocked}
	}
	return SetAnswer{Status: 200}
}

// Lists that decide about a client before the WAF, in their order
// (section 6).
const (
	ByOperatorIP         = "operator_ip"
	ByManualBlock        = "manual_block"
	ByWebsiteIP          = "website_ip"
	ByWebsiteManualBlock = "website_manual_block"
	ByGatewayBlock       = "gateway_block"
	ByWebsiteBlock       = "website_block"
)

// Client is what the lists say about the client of one request.
type Client struct {
	// Website: the host of the request resolves to a website. Without one
	// only the lists of the operator match.
	Website bool
	// OperatorIP is the level of the matching own IP of the operator:
	// none, no_block or bypass_waf.
	OperatorIP         string
	ManualBlock        bool
	WebsiteIP          bool
	WebsiteManualBlock bool
	GatewayBlock       bool
	WebsiteBlock       bool
}

// Decision is what the lists decide for one request.
type Decision struct {
	Action string `json:"action"` // pass, block or none
	By     string `json:"by"`
	// WAF is skip only for an own IP of the operator with bypass_waf.
	WAF string `json:"waf"`
	// Counted: scenarios and rate limits count the request.
	Counted bool `json:"counted"`
	// OwnNetworks: the client passes own_networks of access protection and
	// maintenance.
	OwnNetworks bool `json:"own_networks"`
	// Allowlisted is gateway, website or empty.
	Allowlisted string `json:"allowlisted"`
}

// Decide applies the order of section 6: the first list that matches lets
// the client through or stops it.
func Decide(c Client) Decision {
	operator := c.OperatorIP == "no_block" || c.OperatorIP == "bypass_waf"
	website := c.Website && c.WebsiteIP
	d := Decision{Action: "none", WAF: "evaluate", Counted: true, OwnNetworks: operator || website}
	switch {
	case operator:
		d.Action, d.By, d.Counted, d.Allowlisted = "pass", ByOperatorIP, false, ScopeGateway
		if c.OperatorIP == "bypass_waf" {
			d.WAF = "skip"
		}
	case c.ManualBlock:
		d.Action, d.By = "block", ByManualBlock
	case website:
		d.Action, d.By, d.Counted, d.Allowlisted = "pass", ByWebsiteIP, false, ScopeWebsite
	case c.Website && c.WebsiteManualBlock:
		d.Action, d.By = "block", ByWebsiteManualBlock
	case c.GatewayBlock:
		d.Action, d.By = "block", ByGatewayBlock
	case c.Website && c.WebsiteBlock:
		d.Action, d.By = "block", ByWebsiteBlock
	}
	return d
}

// RunScopeVector parses and validates a website-scope vector input and
// returns the decision its op names.
func RunScopeVector(raw []byte) (any, error) {
	v, err := parse(raw, SchemaScope)
	if err != nil {
		return nil, err
	}
	path, _ := v["path"].(string)
	flag := func(k string) bool { b, _ := v[k].(bool); return b }
	switch v["op"] {
	case "scope":
		s, ok := SettingOf(path)
		if !ok {
			return nil, schemaErr("schild.yaml has no key %s", path)
		}
		return s, nil
	case "value":
		s, ok := SettingOf(path)
		if !ok {
			return nil, schemaErr("schild.yaml has no key %s", path)
		}
		if s.Scope != ScopeWebsite {
			return nil, schemaErr("%s has scope %s", path, s.Scope)
		}
		layers := map[string]any{}
		for _, name := range LayerOrder {
			if x, ok := v[name]; ok {
				layers[name] = x
			}
		}
		return Value(s.Kind, flag("locked"), layers)
	case "set":
		return CheckSet(path, flag("clear"), strs(v["locked"])), nil
	case "decide":
		level, _ := v["operator_ip"].(string)
		return Decide(Client{Website: flag("website"), OperatorIP: level, ManualBlock: flag("manual_block"), WebsiteIP: flag("website_ip"),
			WebsiteManualBlock: flag("website_manual_block"), GatewayBlock: flag("gateway_block"), WebsiteBlock: flag("website_block")}), nil
	}
	return nil, contract.Errf(contract.CodeSchema, "unknown op")
}
