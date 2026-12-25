//go:build !release

package test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	behaviour "github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/caddymodule"
	hot_path "github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/caddymodule"
	storage "github.com/deutschland-schild/schild/gateway/internal/feature/storage/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/caddymodule"
)

// ADR-0004 at a start: with an operator rule that takes the request body away the
// gateway does not come up, and the error names the directive.
func TestStartRefusesRulesThatTakeTheBodyAway(t *testing.T) {
	for _, rule := range []string{
		`SecRuleEngine Off`,
		`SecRule REQUEST_URI "@beginsWith /hook" "id:1000004,phase:1,pass,nolog,ctl:requestBodyAccess=Off"`,
		`Include /etc/schild/more.conf`,
	} {
		dir := t.TempDir()
		rules := filepath.Join(dir, "rules.d")
		if err := os.MkdirAll(rules, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rules, "a.conf"), []byte(rule+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		yaml := fmt.Sprintf("config_version: 0\nnode_name: start\nupstream: { url: \"http://127.0.0.1:9\" }\nstorage: { path: %q }\n", filepath.Join(dir, "data"))
		p := filepath.Join(dir, "schild.yaml")
		if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		gw, err := core.NewGateway(context.Background(), core.Options{ConfigPath: p, NoListeners: true,
			Modules: apptest.LoadModulesWith(t,
				map[string]modules.SchildServiceFactory{"schild.hot_path": new(hot_path.HotPathServiceFactory), "schild.waf": new(caddymodule.WAFServiceFactory), "schild.behaviour": new(behaviour.BehaviourServiceFactory),
					"schild.storage": new(storage.StorageServiceFactory)},
				map[string]string{"waf": fmt.Sprintf(`{"eval_timeout_ms": 5000, "crowdsec": {"auto_update": false}, "local": {"dir": %q}}`, rules)})})
		if err == nil || !strings.Contains(err.Error(), "not allowed in operator rules") {
			t.Errorf("%s: started, err = %v", rule, err)
		}
		_ = gw
	}
}
