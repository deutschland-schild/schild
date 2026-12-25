package standard_test

import (
	"encoding"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig"

	"github.com/deutschland-schild/schild/gateway/caddyplugin"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
)

// ingressFiles are a schild.yaml and the Caddyfile it names, with options in the block schild.
func ingressFiles(t *testing.T, options string) (yaml string) {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "Caddyfile")
	yaml = filepath.Join(dir, "schild.yaml")
	for path, text := range map[string]string{
		file: "{\n\tschild {\n" + options + "\n\t}\n}\n\nhttp://shop.example:8080 {\n\tschild\n\treverse_proxy 127.0.0.1:1\n}\n",
		yaml: "config_version: 0\nprofile: test\nnode_name: test\ningress:\n  caddyfile: " + file + "\nstorage:\n  path: " + dir + "/data\n",
	} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return yaml
}

func modulesOf(t *testing.T, cfg []byte) map[string]json.RawMessage {
	t.Helper()
	var c struct {
		Apps struct {
			Schild struct {
				Modules map[string]json.RawMessage `json:"modules"`
			} `json:"schild"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(cfg, &c); err != nil {
		t.Fatal(err)
	}
	return c.Apps.Schild.Modules
}

func TestGlobalOption(t *testing.T) {
	got, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte("{\n\tschild {\n\t\twaf {\n\t\t\tcrs {\n\t\t\t\tstate detect\n\t\t\t\tparanoia_level dashboard\n\t\t\t}\n\t\t}\n\t\tdashboard {\n\t\t\tlisten 127.0.0.1:9443\n\t\t}\n\t}\n}\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	modules := modulesOf(t, got)
	if s := string(modules["waf"]); s != `{"crs":{"state":"detect"}}` {
		t.Errorf("waf: %s", s)
	}
	if s := string(modules["dashboard"]); s != `{"listen":"127.0.0.1:9443"}` {
		t.Errorf("dashboard: %s", s)
	}
}

func TestGlobalOptionRefuses(t *testing.T) {
	for options, want := range map[string]string{
		"nothing_like_this":                  `no module "nothing_like_this"`,
		"metrics\nmetrics":                   "metrics is there twice",
		"dashboard {\nlisten dashboard x\n}": "wrong argument count",
		"waf {\ncrs {\nstate loud\n}\n}":     "state",
		"waf {\ncrs {\nstates detect\n}\n}":  `no setting "states"`,
		"crawlers {\nlisten_nowhere on\n}":   "crawlers has no settings",
		"geo {\nrefresh_hours dashboard\n}":  "refresh_hours is a whole number",
	} {
		_, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte("{\nschild {\n"+options+"\n}\n}\n"), nil)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", options, err, want)
		}
	}
}

// The adapter and the commands that run next to the gateway get the settings of the block.
func TestSettingsOfTheGlobalOption(t *testing.T) {
	yaml := ingressFiles(t, "waf {\ncrs {\nstate detect\n}\n}")
	body, err := os.ReadFile(yaml)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, err := caddy_config.AdaptSchildYAML(yaml, body)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(modulesOf(t, cfg)["waf"]); s != `{"crs":{"state":"detect"}}` {
		t.Errorf("the adapter gives waf %s", s)
	}
	var own struct {
		CRS struct {
			State string `json:"state"`
		} `json:"crs"`
	}
	if err := caddy_config.ModuleSettings(yaml, "waf", &own); err != nil {
		t.Fatal(err)
	}
	if own.CRS.State != "detect" {
		t.Errorf("a command reads the state %q", own.CRS.State)
	}
}

// Every setting of every module can be written in a Caddyfile.
func TestEverySettingFitsInACaddyfile(t *testing.T) {
	var walk func(path string, typ reflect.Type)
	walk = func(path string, typ reflect.Type) {
		for typ.Kind() == reflect.Pointer {
			typ = typ.Elem()
		}
		p := reflect.PointerTo(typ)
		if p.Implements(reflect.TypeFor[json.Unmarshaler]()) || p.Implements(reflect.TypeFor[encoding.TextUnmarshaler]()) {
			return
		}
		switch typ.Kind() {
		case reflect.Struct:
			for f := range typ.Fields() {
				name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
				if name != "-" && (name != "" || f.Anonymous) {
					walk(path+"."+name, f.Type)
				}
			}
		case reflect.Map:
			walk(path+".<name>", typ.Elem())
		case reflect.Slice:
			elem := typ.Elem()
			if elem.Kind() == reflect.Slice || elem.Kind() == reflect.Map {
				t.Errorf("%s: a list of %s", path, elem)
			}
			walk(path, elem)
		case reflect.String, reflect.Bool, reflect.Int, reflect.Int64, reflect.Float64, reflect.Interface:
		default:
			t.Errorf("%s has the type %s, which caddyfile_settings does not read", path, typ)
		}
	}
	for id, factory := range caddyplugin.Modules() {
		walk(id, reflect.TypeOf(factory).Elem())
	}
}
