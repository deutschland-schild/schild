package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig"
	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	"github.com/spf13/cobra"
)

// The server check is on after `schild init`: its module is in the config that schild makes
// of the starter file. Without it the Server section would stay empty.
func TestServerCheckIsOnAfterInit(t *testing.T) {
	t.Setenv("SCHILD_DATA_DIR", t.TempDir())
	path := filepath.Join(t.TempDir(), "schild.yaml")
	var initCommand cobra.Command
	caddycmd.Commands()["init"].CobraFunc(&initCommand)
	initCommand.Run(&initCommand, []string{"--config", path, "--node-name", "web-1"})
	starter, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := caddyconfig.GetAdapter("schild").Adapt(starter, map[string]any{"filename": path})
	if err != nil {
		t.Fatal(err)
	}
	var adapted struct {
		Apps struct {
			Schild struct {
				Modules map[string]json.RawMessage `json:"modules"`
			} `json:"schild"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(b, &adapted); err != nil {
		t.Fatal(err)
	}
	if _, listed := adapted.Apps.Schild.Modules["servercheck"]; !listed {
		t.Errorf("no server check after schild init: %s", b)
	}
}
