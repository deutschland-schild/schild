package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
)

// TestReloadNamesTheDataDirectory: after a change of data_dir `schild reload` finds no gateway
// there, and says that a reload cannot change it.
func TestReloadNamesTheDataDirectory(t *testing.T) {
	t.Setenv("SCHILD_DATA_DIR", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(path, []byte("{\n\tschild {\n\t\tdata_dir "+dir+"\n\t}\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"reload", "--config", path, "--adapter", "schild"}
	if err := findsGateway(args); err == nil || !strings.Contains(err.Error(), dir) || !strings.Contains(err.Error(), "a reload cannot change it") {
		t.Errorf("%v, want an error that names the directory", err)
	}
	if err := findsGateway(append(args, "--address", "127.0.0.1:2019")); err != nil {
		t.Errorf("with --address: %v", err)
	}
	if err := os.WriteFile(host_commands.SocketPath(dir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := findsGateway(args); err != nil {
		t.Errorf("with a socket: %v", err)
	}
}
