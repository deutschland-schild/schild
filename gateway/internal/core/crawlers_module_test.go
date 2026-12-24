//go:build !release

package core_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	cc "github.com/deutschland-schild/schild/contract/crawlers"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/caddyplugin"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	bots "github.com/deutschland-schild/schild/gateway/internal/feature/bots/impl"
	crawlers_contract "github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
	crawlers "github.com/deutschland-schild/schild/gateway/internal/feature/crawlers/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

const uaGPTBot = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)"

// policies is the crawler control of a gateway.
func policies(t testing.TB, gw *core.Gateway) *crawlers.CrawlersService {
	t.Helper()
	return core.RunningModule[*crawlers.CrawlersService](t, gw)
}

func blockTraining(t *testing.T, s *crawlers.CrawlersService, website string) {
	t.Helper()
	if _, err := s.SetPolicy(t.Context(), website, cc.Input{Categories: map[string]string{"ai_training": cc.Block}}.Next, crawlers_contract.PolicyChange{Actor: cc.ActorDashboard}); err != nil {
		t.Fatal(err)
	}
}

// TestReloadKeepsCrawlerPolicies (RFC-0153): a reload makes the module anew.
// The policies stay in force, one set through the old instance too, and the
// counts go on, in the metrics as well.
func TestReloadKeepsCrawlerPolicies(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: twoWebsites})
	_, port, _ := strings.Cut(h.IngressAddr, ":")
	visit := func(website string, want int) {
		t.Helper()
		req, _ := http.NewRequest("GET", "http://"+h.IngressAddr+"/", nil)
		req.Host = website + ":" + port
		req.Header.Set("User-Agent", uaGPTBot)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GPTBot on %s: %d, want %d", website, resp.StatusCode, want)
		}
	}
	before := policies(t, h.Gateway)
	blockTraining(t, before, "a.example")
	visit("a.example", 403)
	visit("b.example", 200)

	if _, err := h.Reload(); err != nil {
		t.Fatal(err)
	}
	after := policies(t, h.Gateway)
	if before == after {
		t.Fatal("the reload kept the instance of the config before")
	}
	visit("a.example", 403)
	// A request that began before the reload still holds the old instance.
	blockTraining(t, before, "b.example")
	visit("b.example", 403)
	blockTraining(t, after, "a.example")
	if before.StoredPolicyOf("a.example").UpdatedAt != after.StoredPolicyOf("a.example").UpdatedAt {
		t.Error("the old instance does not see a change made through the new one")
	}
	if got := after.OutcomesOf("a.example"); len(got) != 1 || got[0].Blocked != 2 {
		t.Errorf("counts of a.example %+v, want 2 blocked", got)
	}
	if !after.CountingSince().Equal(before.CountingSince()) {
		t.Error("the counts begin anew")
	}
	_, m := get(t, "http://"+h.MetricsAddr+"/metrics", nil)
	if want := `schild_crawler_requests_total{bot="gptbot",outcome="blocked_crawler"} 3`; !strings.Contains(m, want) {
		t.Errorf("metrics lack %s:\n%s", want, grepLines(m, "schild_crawler_"))
	}
}

// TestSettingsLeftNamesCrawlerRules: a config that takes a website away names
// it when it has a policy that blocks something.
func TestSettingsLeftNamesCrawlerRules(t *testing.T) {
	h := apptest.New(t, apptest.Options{})
	website := h.Gateway.Websites().Websites[0].ID
	next := modules.NewWebsitesOfConfig(websites.Input{Mode: websites.ModeProxy, SiteHosts: []string{"other.example"}})
	if left := h.Gateway.SettingsLeft(next); len(left) != 0 {
		t.Fatalf("nothing is set, and %v is left", left)
	}
	blockTraining(t, policies(t, h.Gateway), website)
	if left := h.Gateway.SettingsLeft(next); !slices.Equal(left, []string{website}) {
		t.Fatalf("left %v, want %s", left, website)
	}
}

// TestGatewayWithoutCrawlerControl: a build without the module starts on a
// schild.db with a policy and lets the crawler pass. The agent API says that
// it has no crawler control, after the check of the scope.
func TestGatewayWithoutCrawlerControl(t *testing.T) {
	h := apptest.New(t, apptest.Options{})
	blockTraining(t, policies(t, h.Gateway), h.Gateway.Websites().Websites[0].ID)
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	mods := caddyplugin.Modules()
	delete(mods, "schild.crawlers")
	gw, err := core.NewGateway(t.Context(), core.Options{ConfigPath: filepath.Join(h.Dir, "schild.yaml"), NoListeners: true, Modules: apptest.LoadModulesWith(t, mods, h.AllModuleSettings())})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Stop()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel() // before Stop, which waits for the loops
	gw.Loops(ctx)
	if id, _ := core.RunningModule[*bots.BotsService](t, gw).MatchUA(uaGPTBot); id == 0 {
		t.Error("the bot catalogue is gone with crawler control")
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("User-Agent", uaGPTBot)
	apptest.GateOf(gw).Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "app ok") })).ServeHTTP(w, r)
	if w.Code != 200 || w.Body.String() != "app ok" {
		t.Errorf("GPTBot: %d %s", w.Code, w.Body)
	}
	call := func(method, scope string) (int, string) {
		t.Helper()
		tok, now := contractapi.NewToken(), time.Now().UTC()
		if err := apptest.DatabaseOf(gw).AddAgentToken(t.Context(), store.AgentToken{ID: contractapi.TokenID(tok), Hash: contractapi.HashToken(tok), Scope: scope,
			Label: "agent", Created: now, Expires: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, "/agent/v0/crawlers", strings.NewReader("{}"))
		r.Host = agentListen
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		agentAPIOf(t, gw).Handler(agentListen).ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	for _, c := range []struct {
		method, scope string
		status        int
		code          string
	}{
		{"GET", contractapi.ScopeAgentRead, 404, "not_found"},
		{"POST", contractapi.ScopeCrawlersWrite, 404, "not_found"},
		{"POST", contractapi.ScopeAgentRead, 403, contractapi.CodeScopeRequired},
	} {
		if status, b := call(c.method, c.scope); status != c.status || !strings.Contains(b, `"code":"`+c.code+`"`) {
			t.Errorf("%s with %s: %d %s, want %d %s", c.method, c.scope, status, b, c.status, c.code)
		}
	}
}
