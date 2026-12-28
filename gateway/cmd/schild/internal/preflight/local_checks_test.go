package preflight

import (
	"strings"
	"testing"
)

func TestLocalChecksWarnsOnLongUnixSocketPath(t *testing.T) {
	longDir := "/tmp/" + strings.Repeat("a", maxUnixSocketPath())
	lines, err := localChecks(nil, "", "", longDir)
	if err != nil {
		t.Fatalf("localChecks(longDir) err = %v, want nil", err)
	}
	if out := strings.Join(lines, "\n"); !strings.Contains(out, "WARN") || !strings.Contains(out, "unix socket path") {
		t.Fatalf("localChecks(longDir) = %q, want WARN naming unix socket path", out)
	}
	lines, err = localChecks(nil, "", "", "/tmp/schild")
	if err != nil {
		t.Fatalf("localChecks(/tmp/schild) = %v, want nil", err)
	}
	if out := strings.Join(lines, "\n"); strings.Contains(out, "unix socket path") {
		t.Fatalf("localChecks(/tmp/schild) unexpectedly warned: %q", out)
	}
}
