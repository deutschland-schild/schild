// Package from_outside builds Caddys from a Go module outside of this repository, as xcaddy does,
// and starts them: with the core and single modules, and with the example of a module that somebody
// else wrote (gateway/examples/slow_requests).
package from_outside

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
)

// mandatoryModules are what every build needs (caddyplugin/README.md).
var mandatoryModules = []string{"storage", "hot_path"}

// commandsOfFeature are the features that only bring a command and are no module schild.<name>.
var commandsOfFeature = map[string]string{
	"preflight":      "preflight",
	"setup_wizard":   "init",
	"status_command": "status",
}

// settingsOfModule keep the modules off the ports of a gateway on this machine, and off the
// network.
var settingsOfModule = map[string]func(t *testing.T) string{
	"agentapi":       listensOnFreePort,
	"dashboard":      listensOnFreePort,
	"integrationapi": listensOnFreePort,
	"metrics":        listensOnFreePort,
	"waf":            func(*testing.T) string { return "crowdsec {\n\t\t\t\tauto_update off\n\t\t\t}" },
}

func listensOnFreePort(t *testing.T) string { return "listen " + testport.Free(t) }

// atOnce is how many builds and gateways run side by side: other tests need the processor too.
const atOnce = 4

// TestEveryModuleBuildsAndStartsAlone: an xcaddy build can take any module next to the mandatory
// ones. It needs no other, a gateway starts with it and passes requests on, and it ends cleanly.
func TestEveryModuleBuildsAndStartsAlone(t *testing.T) {
	folders, err := filepath.Glob("../../feature/*/caddymodule")
	if err != nil || len(folders) == 0 {
		t.Fatalf("no modules: %v", err)
	}
	programs := map[string][]string{}
	for _, folder := range folders {
		feature := filepath.Base(filepath.Dir(folder))
		programs[feature] = caddymodulesOf(append(slices.Clone(mandatoryModules), feature)...)
	}
	outside := newOutsideModule(t, programs, nil)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "app ok") }))
	t.Cleanup(backend.Close)

	places := make(chan struct{}, atOnce)
	for feature := range programs {
		t.Run(feature, func(t *testing.T) {
			t.Parallel()
			places <- struct{}{}
			t.Cleanup(func() { <-places })

			website := testport.Free(t)
			settings := ""
			if own := settingsOfModule[feature]; own != nil {
				settings = fmt.Sprintf("%s {\n\t\t\t%s\n\t\t}", feature, own(t))
			}
			caddy := newOwnCaddy(t, outside.build(t, feature), func(dataDir string) string {
				return caddyfile(dataDir, settings, website, backend.URL)
			})
			wantModulesOrCommand(t, caddy, feature)
			caddy.start(t, "http://"+website)
			if _, body, err := visit(t, "http://"+website); body != "app ok" {
				t.Errorf("the website answers %q, %v", body, err)
			}
		})
	}
}

// caddymodulesOf are the packages that register the features, each one once.
func caddymodulesOf(features ...string) (packages []string) {
	for _, feature := range features {
		if pkg := gatewayModule + "/feature/" + feature + "/caddymodule"; !slices.Contains(packages, pkg) {
			packages = append(packages, pkg)
		}
	}
	return packages
}

// caddyfile has one website, shop, in front of backend.
func caddyfile(dataDir, settings, website, backend string) string {
	_, port, _ := net.SplitHostPort(website)
	return fmt.Sprintf(`{
	auto_https off
	schild {
		data_dir %s
		%s
	}
}

http://:%s {
	bind 127.0.0.1
	schild {
		name shop
	}
	reverse_proxy %s
}
`, dataDir, settings, port, backend)
}

// wantModulesOrCommand asks the program itself what is in it. A module that brings another one
// along would hide that a build without it does not work.
func wantModulesOrCommand(t *testing.T, caddy *ownCaddy, feature string) {
	t.Helper()
	want := []string{"schild.hot_path", "schild.storage"}
	if command := commandsOfFeature[feature]; command != "" {
		if help := caddy.output(t, "help"); !regexp.MustCompile(`(?m)^  ` + command + ` `).MatchString(help) {
			t.Errorf("the program has no command %s:\n%s", command, help)
		}
	} else if !slices.Contains(mandatoryModules, feature) {
		want = append(want, "schild."+feature)
	}
	var got []string
	for _, line := range strings.Split(caddy.output(t, "list-modules"), "\n") {
		if strings.HasPrefix(line, "schild.") {
			got = append(got, strings.TrimSpace(line))
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("the program has the modules %v, want %v", got, want)
	}
}
