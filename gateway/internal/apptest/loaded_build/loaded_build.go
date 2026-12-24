// Package loaded_build runs a build of the gateway behind a real Caddy: the modules that the
// test imports, and no others. Importing a module registers it for the whole test binary, so
// a test of another build is a package of its own (caddyplugin/without_crawlers).
package loaded_build

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"

	"github.com/deutschland-schild/schild/gateway/caddyplugin"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	hot_path_impl "github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/request_path"
)

// LoadedBuild is a gateway that runs, with one website that answers "app ok".
type LoadedBuild struct {
	websiteURL string
	gate       *request_path.Gate
}

// LoadBuild starts the build with the defaults of its modules, but on free ports and without
// updates from the network. A build with schild.cluster is the first gateway of a group: one
// that is alone has no stage for it, also with the module. The gateway ends with the test.
func LoadBuild(t *testing.T) *LoadedBuild {
	t.Helper()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "app ok") }))
	t.Cleanup(backend.Close)
	dir, err := os.MkdirTemp("", "lb") // short enough for a socket
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Setenv("SCHILD_DATA_DIR", dir)
	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, []byte("TEST ONLY a secret of the test group, long enough"), 0o600); err != nil {
		t.Fatal(err)
	}
	address := testport.Free(t)
	site := fmt.Sprintf("config_version: 0\nnode_name: t\nlisten: {proxy: %q, metrics: %q}\nupstream: {url: %q}\n", address, testport.Free(t), backend.URL)
	adapted, _, err := caddyconfig.GetAdapter("schild").Adapt([]byte(site), map[string]any{"filename": filepath.Join(dir, "schild.yaml")})
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(adapted, &config); err != nil {
		t.Fatal(err)
	}
	settings := config["apps"].(map[string]any)["schild"].(map[string]any)["modules"].(map[string]any)
	for name, own := range map[string]any{
		"agentapi":  map[string]any{"listen": testport.Free(t)},
		"cluster":   map[string]any{"enabled": true, "listen": testport.Free(t), "secret_file": secret},
		"dashboard": map[string]any{"listen": testport.Free(t)},
		"waf":       map[string]any{"crowdsec": map[string]any{"auto_update": false}},
	} {
		if caddyplugin.Modules()["schild."+name] != nil {
			settings[name] = own
		}
	}
	if adapted, err = json.Marshal(config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })
	if err := caddy.Load(adapted, true); err != nil {
		t.Fatal(err)
	}
	app, err := caddy.ActiveContext().App("schild")
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := app.(*caddyplugin.App).Acquire("")
	if err != nil {
		t.Fatal(err)
	}
	<-gateway.Started
	return &LoadedBuild{websiteURL: "http://" + address, gate: gateway.HotPath.(*hot_path_impl.HotPathService).Gate()}
}

// AbsentStages are the fields of request_path.Modules for which the connected hot path has the
// value for "not there", in their order.
func (b *LoadedBuild) AbsentStages() []string {
	var absent []string
	connected, none := reflect.ValueOf(b.gate.Modules()), reflect.ValueOf(request_path.NoModules())
	for i := range connected.NumField() {
		stage := connected.Field(i).Interface()
		if listeners, ok := stage.([]hot_path.FinishedStage); ok {
			if len(listeners) > 0 && !slices.Contains(listeners, hot_path.NoFinishedStage.FinishedStage()) {
				continue
			}
		} else if stage != none.Field(i).Interface() {
			continue
		}
		absent = append(absent, connected.Type().Field(i).Name)
	}
	return absent
}

// Visit asks the website for path, as a visitor with that user agent.
func (b *LoadedBuild) Visit(t *testing.T, path, userAgent string) (status int, body string) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, b.websiteURL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("User-Agent", userAgent)
	request.Header.Set("Accept", "text/html")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	text, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, string(text)
}
