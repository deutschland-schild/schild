package config_test

import (
	"testing"

	"github.com/deutschland-schild/schild/contract/config"
)

func TestListenHealthValidAndCollisions(t *testing.T) {
	valid := `
config_version: 0
node_name: edge-1
listen:
  proxy: "0.0.0.0:8080"
  dashboard: "127.0.0.1:8788"
  metrics: "127.0.0.1:9101"
  health: "0.0.0.0:8081"
upstream:
  url: "http://127.0.0.1:3000"
`
	cfg, err := config.ParseSite([]byte(valid))
	if err != nil {
		t.Fatalf("valid listen.health rejected: %v", err)
	}
	if cfg.Listen.Health != "0.0.0.0:8081" {
		t.Fatalf("Listen.Health = %q, want 0.0.0.0:8081", cfg.Listen.Health)
	}

	omitted := `
config_version: 0
node_name: edge-1
upstream:
  url: "http://127.0.0.1:3000"
`
	cfg2, err := config.ParseSite([]byte(omitted))
	if err != nil {
		t.Fatalf("omitted listen.health rejected: %v", err)
	}
	if cfg2.Listen.Health != "" {
		t.Fatalf("omitted Listen.Health = %q, want empty", cfg2.Listen.Health)
	}

	collisions := []struct {
		name string
		yaml string
	}{
		{
			name: "equals_metrics",
			yaml: "config_version: 0\nnode_name: edge-1\nlisten:\n  health: \"127.0.0.1:9101\"\nupstream:\n  url: \"http://127.0.0.1:3000\"\n",
		},
		{
			name: "equals_dashboard",
			yaml: "config_version: 0\nnode_name: edge-1\nlisten:\n  health: \"127.0.0.1:8788\"\nupstream:\n  url: \"http://127.0.0.1:3000\"\n",
		},
		{
			name: "equals_proxy",
			yaml: "config_version: 0\nnode_name: edge-1\nlisten:\n  health: \"0.0.0.0:8080\"\nupstream:\n  url: \"http://127.0.0.1:3000\"\n",
		},
		{
			name: "equals_agent_api",
			yaml: "config_version: 0\nnode_name: edge-1\nlisten:\n  health: \"127.0.0.1:8789\"\nagent_api:\n  enabled: true\n  listen: \"127.0.0.1:8789\"\nupstream:\n  url: \"http://127.0.0.1:3000\"\n",
		},
	}

	for _, tc := range collisions {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := config.ParseSite([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected collision error for %s, got nil", tc.name)
			}
		})
	}
}
