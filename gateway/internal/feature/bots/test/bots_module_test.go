//go:build !release

package test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	contractbots "github.com/deutschland-schild/schild/contract/bots"
	cc "github.com/deutschland-schild/schild/contract/crawlers"
	cr "github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/gateway/caddyplugin"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/api_clients"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	behaviour "github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl"
	bots "github.com/deutschland-schild/schild/gateway/internal/feature/bots/impl"
	crawlers_contract "github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

const uaGooglebot = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

// noGoogle is no address of Google.
var noGoogle = netip.MustParseAddr("203.0.113.50")

// lastRequest is the newest request of a client in the request ring.
func lastRequest(t *testing.T, gw *core.Gateway, client netip.Addr) cr.Record {
	t.Helper()
	apptest.RingOf(gw).Flush()
	got, err := apptest.RequestsOf(gw).ByIP(t.Context(), client, 1, time.Now())
	if err != nil || len(got) != 1 {
		t.Fatalf("%d requests of %s: %v", len(got), client, err)
	}
	return got[0]
}

// TestReloadOfBots (RFC-0153): the settings of the module come with a
// reload, and everybody who asks the catalogue asks the new instance: the gate,
// the monitoring, crawler control and the pages.
func TestReloadOfBots(t *testing.T) {
	const on, off = `{"ranges_fetch": false}`, `{"ranges_fetch": false, "verify": {"ranges": false}}`
	h := apptest.New(t, apptest.Options{Listeners: true, ModuleSettings: map[string]string{"bots": on}})
	h.Login()
	website := h.Gateway.Websites().Websites[0].ID
	if _, err := apptest.CrawlersOf(t, h.Gateway).SetPolicy(t.Context(), website, cc.Input{Impersonators: cc.Block}.Next, crawlers_contract.PolicyChange{Actor: cc.ActorDashboard}); err != nil {
		t.Fatal(err)
	}
	// A client that says it is Googlebot: an impersonator by the address ranges,
	// and only a claim without them.
	check := func(when string, ranges bool) *bots.BotsService {
		t.Helper()
		status, verdict := http.StatusOK, reqring.VerificationClaimed
		if ranges {
			status, verdict = http.StatusForbidden, reqring.VerificationMismatch
		}
		s := apptest.ModuleOf[*bots.BotsService](h.Gateway)
		if apptest.ModuleOf[*behaviour.BehaviourService](h.Gateway).BotCatalogue() != s {
			t.Errorf("%s: the behaviour rules ask another catalogue", when)
		}
		if got := apptest.MonitorOf(h.Gateway).BotVerification(); got != ranges {
			t.Errorf("%s: bot verification %v", when, got)
		}
		req, _ := http.NewRequest("GET", h.Proxy.URL+"/", nil)
		req.Header.Set("X-Forwarded-For", noGoogle.String())
		req.Header.Set("User-Agent", uaGooglebot)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != status {
			t.Errorf("%s: crawler control answers %d, want %d", when, resp.StatusCode, status)
		}
		if got := lastRequest(t, h.Gateway, noGoogle).Verification; got != contractbots.Verifications[verdict-1] {
			t.Errorf("%s: the monitoring says %q, want %q", when, got, contractbots.Verifications[verdict-1])
		}
		now := time.Now().UTC()
		code, b := h.API("GET", "/requests/bots?from="+now.Add(-time.Hour).Format(time.RFC3339)+"&to="+now.Format(time.RFC3339), nil)
		var o cr.BotOverview
		if err := json.Unmarshal(b, &o); code != 200 || err != nil || o.Verification.Ranges != ranges {
			t.Errorf("%s: the page about bots: %d %v %+v", when, code, err, o.Verification)
		}
		return s
	}
	before := check("at the start", true)
	h.ModuleSettings["bots"] = off
	if _, err := h.Reload(); err != nil {
		t.Fatal(err)
	}
	if check("after the reload", false) == before {
		t.Fatal("the reload kept the instance of the config before")
	}
	// A request that began before the reload still holds the old instance.
	id, _ := before.MatchUA(uaGooglebot)
	if got := before.Verify(id, noGoogle); got != bots.VerificationMismatch {
		t.Errorf("the old instance says %d", got)
	}
}

// TestRobotsOfBots: a request to a path the robots.txt of the website asks a bot
// not to read counts on the page about bots, and the list of requests names the
// bot, after a reload too.
func TestRobotsOfBots(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true, ModuleSettings: map[string]string{"bots": `{"ranges_fetch": false}`}})
	h.Login()
	website := h.Gateway.Websites().Websites[0].ID
	h.Backend.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "User-agent: GPTBot\nDisallow: /private\n")
	})
	r := apptest.ModuleOf[*bots.BotsService](h.Gateway).Robots()
	r.ReplaceWebsites([]bots.ObservedWebsite{{ID: website}})
	r.Refresh(t.Context())

	get := func(path string) []byte {
		now := time.Now().UTC()
		_, b := h.API("GET", path+"?from="+now.Add(-time.Hour).Format(time.RFC3339)+"&to="+now.Add(time.Minute).Format(time.RFC3339), nil)
		return b
	}
	disallowed := func() (n int64) {
		t.Helper()
		b := get("/requests/bots")
		var o cr.BotOverview
		if err := json.Unmarshal(b, &o); err != nil {
			t.Fatal(err)
		}
		for _, e := range o.Bots {
			if e.ID == "gptbot" && e.Robots != nil {
				n = e.Robots.DisallowedRequests
			}
		}
		return n
	}
	for want := int64(1); want <= 2; want++ {
		req, _ := http.NewRequest("GET", h.Proxy.URL+"/private/x", nil)
		req.Header.Set("User-Agent", apptest.UaGPTBot)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		h.WaitFor("the request on the page about bots", func() bool { return disallowed() == want })
		if n := strings.Count(string(get("/requests")), `"gptbot"`); n != int(want) {
			t.Errorf("%d requests name the bot, want %d", n, want)
		}
		if _, err := h.Reload(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestGatewayWithoutBots: a build without the module knows no bot. Crawler rules
// stay stored and block nothing, a request that calls itself a bot is no
// visitor, and the pages have an empty catalogue.
func TestGatewayWithoutBots(t *testing.T) {
	h := apptest.New(t, apptest.Options{})
	website := h.Gateway.Websites().Websites[0].ID
	apptest.BlockTraining(t, apptest.CrawlersOf(t, h.Gateway), website)
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	mods := caddyplugin.Modules()
	delete(mods, "schild.bots")
	gw, err := core.NewGateway(t.Context(), core.Options{ConfigPath: filepath.Join(h.Dir, "schild.yaml"), NoListeners: true, Modules: apptest.LoadModulesWith(t, mods, h.AllModuleSettings())})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Stop()
	if err := gw.Start(); err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("User-Agent", apptest.UaGPTBot)
	apptest.GateOf(gw).Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "app ok") })).ServeHTTP(w, r)
	if w.Code != 200 || w.Body.String() != "app ok" {
		t.Errorf("GPTBot: %d %s", w.Code, w.Body)
	}
	if got := lastRequest(t, gw, netip.MustParseAddr("192.0.2.1")); got.Bot != "" || got.Verification != "" {
		t.Errorf("the monitoring knows a bot: %+v", got)
	}
	if apptest.MonitorOf(gw).BotVerification() {
		t.Error("the monitoring says that bots are verified")
	}
	if e := apptest.CrawlersOf(t, gw).StoredPolicyOf(website); e == nil || e.Policy.Categories["ai_training"] != cc.Block {
		t.Errorf("the stored policy: %+v", e)
	}
	tok, now := contractapi.NewToken(), time.Now().UTC()
	if err := apptest.DatabaseOf(gw).AddAgentToken(t.Context(), store.AgentToken{ID: contractapi.TokenID(tok), Hash: contractapi.HashToken(tok), Scope: contractapi.ScopeAgentRead,
		Label: "agent", Created: now, Expires: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"/agent/v0/requests/bots": `"catalogue_version":"2000-01-01.0"`,
		"/agent/v0/crawlers":      `"ai_training":"block"`,
	} {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = apptest.AgentListen
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		api_clients.AgentAPIOf(t, gw).Handler(apptest.AgentListen).ServeHTTP(w, r)
		if b := strings.ReplaceAll(w.Body.String(), " ", ""); w.Code != 200 || !strings.Contains(b, want) {
			t.Errorf("%s: %d %s, want %s", path, w.Code, w.Body, want)
		}
	}
}
