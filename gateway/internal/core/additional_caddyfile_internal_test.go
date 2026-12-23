package core

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

type plainModule struct{}

func (plainModule) Build(context.Context, modules.SchildCore) (modules.SchildService, error) {
	return nil, nil
}

type addsText struct{ plainModule }

func (addsText) Caddyfile(string) (string, error) { return "a.example {\n}\n", nil }

// Two modules cannot both add to the Caddyfile: a load of one would take the
// text of the other away.
func TestOneModuleAddsToTheCaddyfile(t *testing.T) {
	if m, err := caddyfileModule(map[string]modules.SchildServiceFactory{"schild.a": plainModule{}}); m != nil || err != nil {
		t.Fatalf("a build without one: %v %v", m, err)
	}
	if m, err := caddyfileModule(map[string]modules.SchildServiceFactory{"schild.a": plainModule{}, "schild.b": addsText{}}); m == nil || err != nil {
		t.Fatalf("a build with one: %v %v", m, err)
	}
	if _, err := caddyfileModule(map[string]modules.SchildServiceFactory{"schild.a": addsText{}, "schild.b": addsText{}}); err == nil || !strings.Contains(err.Error(), "two modules") {
		t.Fatalf("a build with two: %v", err)
	}
}

// Without the module, routes that are stored refuse the start, also those that
// nobody can read. No routes do not.
func TestStoredRoutesNeedTheirModule(t *testing.T) {
	for _, c := range []struct{ name, file, want string }{
		{"no file", "", ""},
		{"no routes", "[]\n", ""},
		{"a route", `[{"id": "shop", "hosts": ["shop.example", "www.shop.example"]}]`, "shop.example, www.shop.example (route shop)"},
		{"unreadable", "[{", "routes.json"},
	} {
		dir := t.TempDir()
		if c.file != "" {
			if err := os.WriteFile(filepath.Join(dir, routesFile), []byte(c.file), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		err := checkRoutesModule(dir, map[string]modules.SchildServiceFactory{"schild.other": plainModule{}})
		if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q in the error", c.name, err, c.want)
		}
		if err := checkRoutesModule(dir, map[string]modules.SchildServiceFactory{routesModule: plainModule{}}); err != nil {
			t.Errorf("%s, with the module: %v", c.name, err)
		}
	}
}
