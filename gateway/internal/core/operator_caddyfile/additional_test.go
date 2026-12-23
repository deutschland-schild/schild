package operator_caddyfile

import (
	"context"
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
