//go:build !release

package core_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	hc "github.com/deutschland-schild/schild/contract/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	humancheck "github.com/deutschland-schild/schild/gateway/internal/feature/humancheck/impl"
)

// humanCheck is the browser check of a gateway.
func humanCheck(t testing.TB, gw *core.Gateway) *humancheck.HumanCheckService {
	t.Helper()
	return core.RunningModule[*humancheck.HumanCheckService](t, gw)
}

// TestReloadKeepsTheBrowserCheck (RFC-0153): a reload makes the browser check
// anew, and a visitor does not notice it. Who passed is not asked again, a
// solution counts once, the dashboard counts on, and a policy set through the
// old instance is in force.
func TestReloadKeepsTheBrowserCheck(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: twoWebsites})
	h.Login()
	policy := map[string]any{"mode": "always", "difficulty": hc.MinDifficulty}
	if code, b := h.API("PUT", "/websites/a.example/human-check", policy); code != 200 {
		t.Fatalf("%d %s", code, b)
	}
	_, port, _ := strings.Cut(h.IngressAddr, ":")
	visit := func(method, website, path, cookie string, form url.Values) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequest(method, "http://"+h.IngressAddr+path, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = website + ":" + port
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0")
		req.Header.Set("Accept", "text/html")
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if cookie != "" {
			req.Header.Set("Cookie", hc.CookieName+"="+cookie)
		}
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}

	// A visitor solves the task.
	resp, page := visit("GET", "a.example", "/", "", nil)
	if resp.StatusCode != hc.StatusChallenge {
		t.Fatalf("a page view without a check: %d", resp.StatusCode)
	}
	field := func(pattern string) string {
		t.Helper()
		m := regexp.MustCompile(pattern).FindStringSubmatch(page)
		if m == nil {
			t.Fatalf("no %s in the page", pattern)
		}
		return m[1]
	}
	salt, task := field(`data-salt="([^"]+)"`), field(`data-challenge="([^"]+)"`)
	number := 0
	for hc.PoWHash(salt, number) != task {
		if number++; number > hc.MinDifficulty {
			t.Fatal("the task has no solution")
		}
	}
	verify := humanCheck(t, h.Gateway).Current().Prefix + "verify"
	solution := url.Values{"token": {field(`name="token" value="([^"]+)"`)}, "number": {strconv.Itoa(number)}}
	if resp, _ = visit("POST", "a.example", verify, "", solution); resp.StatusCode != http.StatusSeeOther || len(resp.Cookies()) != 1 {
		t.Fatalf("the solution: %d, cookies %v", resp.StatusCode, resp.Cookies())
	}
	passed := resp.Cookies()[0].Value

	before := humanCheck(t, h.Gateway)
	if _, err := h.Reload(); err != nil {
		t.Fatal(err)
	}
	after := humanCheck(t, h.Gateway)
	if before == after {
		t.Fatal("the reload kept the instance of the config before")
	}
	if resp, _ = visit("GET", "a.example", "/", passed, nil); resp.StatusCode != 200 {
		t.Errorf("a visitor who passed is asked again after the reload: %d", resp.StatusCode)
	}
	if resp, _ = visit("GET", "a.example", "/", "", nil); resp.StatusCode != hc.StatusChallenge {
		t.Errorf("a new visitor after the reload: %d", resp.StatusCode)
	}
	if resp, _ = visit("POST", "a.example", verify, "", solution); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a solution counts twice after the reload: %d", resp.StatusCode)
	}
	code, b := h.API("GET", "/websites/a.example/human-check", nil)
	if want := `"counts":{"served":2,"passed":1,"nojs":0,"invalid":1}`; code != 200 || !strings.Contains(string(b), want) || !strings.Contains(string(b), `"mode":"always"`) {
		t.Errorf("the dashboard after the reload: %d %s, want %s", code, b, want)
	}

	// A call that began before the reload still holds the old instance.
	if _, err := before.SetPolicy(t.Context(), "b.example", hc.Policy{Mode: hc.ModeAlways}, "dashboard", ""); err != nil {
		t.Fatal(err)
	}
	if resp, _ = visit("GET", "b.example", "/", "", nil); resp.StatusCode != hc.StatusChallenge {
		t.Errorf("a policy set through the old instance is not in force: %d", resp.StatusCode)
	}
}

// TestGatewayWithoutBrowserCheck: a build without the module starts on a
// schild.db with a policy, asks no visitor and leaves the policy as it is.
func TestGatewayWithoutBrowserCheck(t *testing.T) {
	h := apptest.New(t, apptest.Options{})
	website := h.Gateway.Websites().Websites[0].ID
	if _, err := humanCheck(t, h.Gateway).SetPolicy(t.Context(), website, hc.Policy{Mode: hc.ModeAlways}, "dashboard", ""); err != nil {
		t.Fatal(err)
	}
	stored, err := apptest.DatabaseOf(h.Gateway).Get(t.Context(), humancheck.StoreKey)
	if err != nil {
		t.Fatal(err)
	}
	status := func(gw *core.Gateway) int {
		w, r := httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil)
		r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0")
		r.Header.Set("Accept", "text/html")
		apptest.GateOf(gw).Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(w, r)
		return w.Code
	}
	if n := status(h.Gateway); n != hc.StatusChallenge {
		t.Fatalf("with the module: %d", n)
	}
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	gw, err := core.NewGateway(t.Context(), core.Options{ConfigPath: filepath.Join(h.Dir, "schild.yaml"), Modules: apptest.NeededModules(t), NoListeners: true})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Stop()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel() // before Stop, which waits for the loops
	gw.Loops(ctx)
	if n := status(gw); n != 200 {
		t.Errorf("without the module: %d", n)
	}
	if now, err := apptest.DatabaseOf(gw).Get(t.Context(), humancheck.StoreKey); err != nil || !bytes.Equal(now, stored) {
		t.Errorf("the stored policy changed (%v): %s", err, now)
	}
}

// A single gateway rotates the keys of the browser check while it runs,
// not only at its start: the task is the one the group runs.
func TestSingleGatewayRotatesBrowserCheckKeysWhileItRuns(t *testing.T) {
	t.Cleanup(core.SetHumanCheckKeysLook(time.Second))
	h := apptest.New(t, apptest.Options{})
	key := string(humanCheck(t, h.Gateway).Current().ClearanceKey)
	// The first look finds young keys and changes nothing.
	time.Sleep(1200 * time.Millisecond)
	if string(humanCheck(t, h.Gateway).Current().ClearanceKey) != key {
		t.Fatal("young keys were rotated")
	}
	if err := h.Gateway.AgeHumanCheckKeys(context.Background(), time.Now().UTC().Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	h.WaitFor("the keys are rotated", func() bool {
		st := humanCheck(t, h.Gateway).Current()
		return string(st.ClearanceKey) != key && string(st.PrevClearanceKey) == key
	})
}
