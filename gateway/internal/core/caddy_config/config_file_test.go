package caddy_config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
)

// The commands of the host read the config of Caddy too.
func TestCaddyJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "caddy.json")
	text := `{"apps": {"schild": {"node_name": "gw-7", "modules": {"export": {"queue_size": 64}}}}}`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadSettings(path)
	if err != nil || cfg.NodeName != "gw-7" {
		t.Fatalf("%v, %+v", err, cfg)
	}
	var export struct {
		QueueSize int `json:"queue_size"`
	}
	if err := ModuleSettings(path, "export", &export); err != nil || export.QueueSize != 64 {
		t.Errorf("module: %v, %+v", err, export)
	}
	if err := ModuleSettings(path, "geo", &export); err != nil {
		t.Errorf("a module that is not in the file: %v", err)
	}
	var other struct{}
	if err := ModuleSettings(path, "export", &other); err == nil {
		t.Error("an unknown key is not refused")
	}
}

// A Caddyfile has the same settings in its global option schild.
func TestSettingsOfACaddyfile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "Caddyfile")
	text := "{\n\tschild {\n\t\tnode_name gw-7\n\t\thot_path {\n\t\t\twaiting_page off\n\t\t}\n\t}\n}\nhttp://a.example.test {\n\tschild\n\trespond ok\n}\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	settings, err := LoadSettings(path)
	if err != nil || settings.NodeName != "gw-7" || settings.Profile != gateway_settings.ProfileProduction {
		t.Fatalf("%v, %+v", err, settings)
	}
	var hotPath map[string]any
	if err := ModuleSettings(path, "hot_path", &hotPath); err != nil || len(hotPath) != 1 {
		t.Errorf("module: %v, %+v", err, hotPath)
	}
	if CaddyfileAt(path) != path || CaddyfileAt("caddy.json") != "" {
		t.Errorf("Caddyfile %q, of a JSON %q", CaddyfileAt(path), CaddyfileAt("caddy.json"))
	}
	if _, err := ParseSettings(path, []byte("{\n\tschild {\n\t\tnode_name \"no name\"\n\t}\n}\n")); err == nil || !strings.Contains(err.Error(), "node_name") {
		t.Errorf("a wrong name: %v", err)
	}
}

// Caddy takes one block of global options, which stands first.
func TestHasGlobalOptions(t *testing.T) {
	for text, want := range map[string]bool{
		"{\n\tauto_https off\n}\nhttp://a.example.test {\n}\n": true,
		"# a comment\n\n{\n}\n":                                true,
		"http://a.example.test {\n}\n":                         false,
		"(schild) {\n\tschild\n}\n":                            false,
		"":                                                     false,
	} {
		path := filepath.Join(t.TempDir(), "Caddyfile")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := HasGlobalOptions(path); err != nil || got != want {
			t.Errorf("%q: %v %v, want %v", text, got, err, want)
		}
	}
}
