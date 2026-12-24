package ingress_command

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_commands"
)

// TestIngressValidateFileAccess: a log file the user cannot write keeps
// schild from starting, so `schild ingress validate` refuses it before the
// swap; a writable one passes.
func TestIngressValidateFileAccess(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may write everywhere")
	}
	logs := filepath.Join(t.TempDir(), "log", "caddy")
	if err := os.MkdirAll(logs, 0o755); err != nil {
		t.Fatal(err)
	}
	caddyfile := "(schild) {\n\tschild\n}\nhttp://shop.example.de:18080 {\n\timport schild\n\tlog {\n\t\toutput file " + filepath.Join(logs, "new", "a.log") + "\n\t}\n\treverse_proxy 127.0.0.1:9\n}\n"
	cfg := test_commands.WriteStandalone(t, caddyfile)
	old := readUnitSandbox
	defer func() { readUnitSandbox = old }()
	readUnitSandbox = func() unitSandbox { return unitSandbox{Known: true} }
	var err error
	out := test_commands.CaptureStdout(t, func() { err = runIngress([]string{"validate", "-config", cfg}) })
	if err != nil || !strings.Contains(out, "a.log is writable") || !strings.Contains(out, "file access: ok for this user") || !strings.HasSuffix(out, "result: PASS\n") {
		t.Fatalf("writable log directory: %v\n%s", err, out)
	}
	if _, statErr := os.Stat(filepath.Join(logs, "new")); statErr == nil {
		t.Fatal("validate created the log directory")
	}
	if err := os.Chmod(logs, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(logs, 0o755)
	out = test_commands.CaptureStdout(t, func() { err = runIngress([]string{"validate", "-config", cfg}) })
	// The directory of the log file does not exist: the advice creates it.
	missing := filepath.Join(logs, "new")
	if err == nil || !strings.Contains(err.Error(), "schild would not start") || !strings.Contains(out, "REFUSE    log file") ||
		!strings.Contains(out, "sudo mkdir -p "+missing+" && sudo chown -R ") || !strings.Contains(out, " "+missing+" (the way back: sudo chown -R caddy "+missing+")\n") {
		t.Fatalf("read-only log directory: %v\n%s", err, out)
	}
	// In a container there is no sudo, no user schild and no caddy to go back to.
	readUnitSandbox = func() unitSandbox { return unitSandbox{None: true} }
	out = test_commands.CaptureStdout(t, func() { err = runIngress([]string{"validate", "-config", cfg}) })
	if want := fmt.Sprintf(": mkdir -p %s && chown -R %d:%d %s (as root, in a container that mounts the volume)\n", missing, os.Getuid(), os.Getgid(), missing); err == nil || !strings.Contains(out, want) || strings.Contains(out, "sudo") || strings.Contains(out, "caddy "+missing) {
		t.Fatalf("container, read-only log directory: %v, want %q\n%s", err, want, out)
	}
	readUnitSandbox = func() unitSandbox { return unitSandbox{Known: true} }
	// -adapt-only is for machines without the server's files: no file check.
	if err := runIngress([]string{"validate", "-config", cfg, "-adapt-only"}); err != nil {
		t.Fatalf("-adapt-only: %v", err)
	}
}
