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

	_ "github.com/deutschland-schild/schild/gateway/caddyplugin"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
)

// caddyfileWith is a Caddyfile with options in the global option schild.
func caddyfileWith(t *testing.T, options string) (path string) {
	t.Helper()
	dir := t.TempDir()
	path = filepath.Join(dir, "Caddyfile")
	text := "{\n\tschild {\n\t\tdata_dir " + dir + "/data\n" + options + "\n\t}\n}\n\nhttp://shop.example:8080 {\n\tschild\n\treverse_proxy 127.0.0.1:1\n}\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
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
	got, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte("{\n\tschild {\n\t\twaf {\n\t\t\tcrs {\n\t\t\t\tmode detect\n\t\t\t\tparanoia_level dashboard\n\t\t\t}\n\t\t}\n\t\tdashboard 127.0.0.1:9443\n\t}\n}\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	modules := modulesOf(t, got)
	if s := string(modules["waf"]); s != `{"crs":{"mode":"detect"}}` {
		t.Errorf("waf: %s", s)
	}
	if s := string(modules["dashboard"]); s != `{"enabled":true,"listen":"127.0.0.1:9443"}` {
		t.Errorf("dashboard: %s", s)
	}
}

func TestGlobalOptionRefuses(t *testing.T) {
	for options, want := range map[string]string{
		"nothing_like_this":                        `no module "nothing_like_this"`,
		"metrics\nmetrics":                         "metrics is there twice",
		"dashboard 127.0.0.1:1 x":                  "wrong argument count",
		"waf {\ncrs {\nmode loud\n}\n}":            "mode",
		"waf {\ncrs {\nstate detect\n}\n}":         `no setting "state"`,
		"crawlers {\nlisten_nowhere on\n}":         "crawlers has no settings",
		"geo {\nauto_update_interval dashboard\n}": "auto_update_interval",
	} {
		_, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte("{\nschild {\n"+options+"\n}\n}\n"), nil)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", options, err, want)
		}
	}
}

// The adapter and the commands that run next to the gateway get the settings of the block.
func TestSettingsOfTheGlobalOption(t *testing.T) {
	path := caddyfileWith(t, "waf {\ncrs {\nmode detect\n}\n}")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, err := caddy_config.Adapt(path, body)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(modulesOf(t, cfg)["waf"]); s != `{"crs":{"mode":"detect"}}` {
		t.Errorf("the adapter gives waf %s", s)
	}
	var own struct {
		CRS struct {
			Mode string `json:"mode"`
		} `json:"crs"`
	}
	if err := caddy_config.ModuleSettings(path, "waf", &own); err != nil {
		t.Fatal(err)
	}
	if own.CRS.Mode != "detect" {
		t.Errorf("a command reads the mode %q", own.CRS.Mode)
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
	for id, factory := range caddymodule.Modules() {
		walk(id, reflect.TypeOf(factory).Elem())
	}
}
