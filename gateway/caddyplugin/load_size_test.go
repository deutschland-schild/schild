package caddyplugin

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract"
)

func TestLoadInstanceRejectsOversizeConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oversize.yaml")
	if err := os.WriteFile(path, bytes.Repeat([]byte("#"), contract.MaxConfigBytes+16), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := loadInstance(path)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("loadInstance err = %v, want oversize error", err)
	}
}
