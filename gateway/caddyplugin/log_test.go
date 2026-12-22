package caddyplugin

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

// TestLogTargetMovesWithTheConfig: a logger made before a reload, with its
// attributes and groups, writes to the logger of the new config after it.
func TestLogTargetMovesWithTheConfig(t *testing.T) {
	var first, second bytes.Buffer
	var target logTarget
	target.set(slog.New(slog.NewJSONHandler(&first, nil)))
	l := target.logger().With("a", 1).WithGroup("g").With("b", 2)
	l.Info("one")
	target.set(slog.New(slog.NewJSONHandler(&second, &slog.HandlerOptions{Level: slog.LevelWarn})))
	l.Info("below the new level")
	l.Warn("two", "c", 3)

	if n := strings.Count(first.String(), "\n"); n != 1 || !strings.Contains(first.String(), `"msg":"one"`) {
		t.Errorf("first logger: %s", first.String())
	}
	var got map[string]any
	if err := json.Unmarshal(second.Bytes(), &got); err != nil {
		t.Fatalf("second logger: %v: %s", err, second.String())
	}
	g, _ := got["g"].(map[string]any)
	if got["msg"] != "two" || got["a"] != 1.0 || g["b"] != 2.0 || g["c"] != 3.0 {
		t.Errorf("record after the move: %v", got)
	}
}

// TestLogsGoToTheLogOfTheConfig: schild logs where the Caddy config says,
// from the first start on, and after a reload where the new config says.
func TestLogsGoToTheLogOfTheConfig(t *testing.T) {
	site := writeSite(t, "")
	load := func(file string, apps map[string]any) error {
		t.Helper()
		var cfg map[string]any
		if err := json.Unmarshal(siteConfig(t, site.cfgPath, apps), &cfg); err != nil {
			t.Fatal(err)
		}
		cfg["logging"] = map[string]any{"logs": map[string]any{"schild": map[string]any{
			"writer":  map[string]any{"output": "file", "filename": file},
			"encoder": map[string]any{"format": "json"},
			"include": []string{"schild"},
		}}}
		b, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return caddy.Load(b, true)
	}
	defer func() { _ = caddy.Stop() }()
	one, two := filepath.Join(site.dir, "one.log"), filepath.Join(site.dir, "two.log")
	if err := load(one, nil); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(one); err != nil || !strings.Contains(string(b), "setup_code") {
		t.Fatalf("the first start is not in the log of the config: %v: %s", err, b)
	}
	if err := load(two, nil); err != nil {
		t.Fatal(err)
	}
	// A load that fails leaves the log where it is.
	bad := failingApps(t)
	for range 10 {
		if err := load(filepath.Join(site.dir, "failed.log"), bad); err == nil {
			t.Fatal("a config with a busy address started")
		}
	}
	const line = "a line after the reload"
	v, _ := states.LoadOrStore(site.dataDir(), nil)
	defer func() { _, _ = states.Delete(site.dataDir()) }()
	v.(*state).log.logger().Warn(line)
	if b, err := os.ReadFile(two); err != nil || !strings.Contains(string(b), line) {
		t.Fatalf("after the reload: %v: %s", err, b)
	}
}
