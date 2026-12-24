package caddy_config

import (
	"os"
	"path/filepath"
	"testing"
)

// The commands of the host read the config of Caddy too.
func TestCaddyJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "caddy.json")
	text := `{"apps": {"schild": {"site": {"config_version": 0, "node_name": "gw-7", "upstream": {"url": "http://127.0.0.1:9"}}, "modules": {"export": {"queue_size": 64}}}}}`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := LoadSettings(path)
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

func TestReadAdapterInput(t *testing.T) {
	yaml := []byte("config_version: 0\nnode_name: web-1\n")
	if in, err := readAdapterInput("/etc/schild/schild.yaml", yaml); err != nil || string(in.Site) != string(yaml) || in.Path != "/etc/schild/schild.yaml" || in.Modules != nil {
		t.Errorf("a schild.yaml: %+v, %v", in, err)
	}
	in, err := readAdapterInput("/etc/schild/caddy.json", []byte(`{"apps": {"schild": {"config_file": "/etc/schild/schild.yaml", "site": {"node_name": "web-1"}, "modules": {"export": {"batch_size": 7}}}}}`))
	if err != nil || in.Path != "/etc/schild/schild.yaml" || string(in.Site) != `{"node_name": "web-1"}` || string(in.Modules["export"]) != `{"batch_size": 7}` {
		t.Errorf("a JSON of Caddy: %+v, %v", in, err)
	}
	if _, err := readAdapterInput("/etc/schild/caddy.json", []byte(`{"apps": {"schild": {}}}`)); err == nil {
		t.Error("a JSON without the content of schild.yaml was not refused")
	}
}
