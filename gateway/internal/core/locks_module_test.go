//go:build !release

package core_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
)

// TestLocksNeedTheModule (RFC-0153, AC-11): a build without the access lock
// does not start on a schild.db that holds one, names the module and the
// website, and starts once no lock is stored.
func TestLocksNeedTheModule(t *testing.T) {
	t.Parallel()
	for what, set := range map[string]map[string]any{
		"/access":      {"scope": "site", "addresses": []string{"198.51.100.0/24"}},
		"/maintenance": {"on": true},
		"":             nil,
	} {
		t.Run("stored"+what, func(t *testing.T) {
			t.Parallel()
			h := apptest.New(t, apptest.Options{})
			if what != "" {
				h.Login()
				if code, b := h.API("PUT", "/websites/default"+what, set); code != 200 {
					t.Fatalf("%d %s", code, b)
				}
			}
			if err := h.Stop(); err != nil {
				t.Fatal(err)
			}
			gw, err := core.NewGateway(t.Context(), core.Options{ConfigPath: filepath.Join(h.Dir, "schild.yaml"), Modules: apptest.NeededModules(t), NoListeners: true})
			if gw != nil {
				defer gw.Stop()
			}
			if what == "" {
				if err != nil {
					t.Fatalf("no lock is stored, and the gateway does not start: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "schild.accesslock") || !strings.Contains(err.Error(), "is on for default,") {
				t.Fatalf("a gateway without the module starts on a stored lock: %v", err)
			}
		})
	}
}
