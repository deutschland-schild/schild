// Package without_crawlers tests the build of package standard without the module crawlers. It
// is a package of its own because importing a module, as other tests do, registers it for the
// whole test binary.
package without_crawlers

import (
	"go/parser"
	"go/token"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	_ "github.com/deutschland-schild/schild/gateway/caddyplugin"
	_ "github.com/deutschland-schild/schild/gateway/feature/accesslock/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/agent_api/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/allowlist/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/audit_log/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/behaviour/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/blocked_addresses/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/bots/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/certificates/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/cluster/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/dashboard/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/dynamic_routes/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/events/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/export/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/geo/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/hot_path/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/humancheck/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/integration_api/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/jobs/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/metrics/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/monitoring/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/released_clients/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/server_check/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/settings_introspection/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/storage/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/waf/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/loaded_build"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
)

// TestOnlyCrawlersIsMissing: a module that joins the standard build joins this one too, so
// that the test below is about every other stage.
func TestOnlyCrawlersIsMissing(t *testing.T) {
	standard, err := parser.ParseFile(token.NewFileSet(), "../standard/standard.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, spec := range standard.Imports {
		_, path, isModule := strings.Cut(strings.Trim(spec.Path.Value, `"`), "/feature/")
		name := strings.TrimSuffix(path, "/caddymodule")
		if name == "hot_path" { // the one feature whose module has another name
			name = "limits"
		}
		if isModule && name != "crawlers" {
			want = append(want, "schild."+name)
		}
	}
	slices.Sort(want)
	if got := slices.Sorted(maps.Keys(caddymodule.Modules())); !slices.Equal(got, want) {
		t.Errorf("modules %v, want those of the standard build without crawlers: %v", got, want)
	}
}

// AC-4 of RFC-0174: a request passes the missing stage as if the module had nothing to say,
// and every other stage is there. TestBuildWithoutAStage of the hot path shows that each of
// them is asked, and in which order.
func TestBuildWithoutCrawlersRunsEveryOtherStage(t *testing.T) {
	build := loaded_build.LoadBuild(t)
	if absent := build.AbsentStages(); !slices.Equal(absent, []string{"Crawlers"}) {
		t.Errorf("the connected hot path has nobody for %q, want Crawlers alone", absent)
	}
	const crawler = "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)"
	if status, body := build.Visit(t, "/", crawler); status != http.StatusOK || body != "app ok" {
		t.Errorf("a crawler gets %d %q, want the website", status, body)
	}
	if status, _ := build.Visit(t, "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", crawler); status != http.StatusForbidden {
		t.Errorf("an attack gets %d, want %d: the rules come after the missing stage", status, http.StatusForbidden)
	}
}
