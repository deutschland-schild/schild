package impl

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	hc "github.com/deutschland-schild/schild/contract/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
)

func TestInterstitialAndVerifyFlow(t *testing.T) {
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	g := NewHumanCheckState()
	st := g.Current().clone()
	st.Entries["example.org"] = &humancheck.StoredHumanCheckPolicy{
		Policy: hc.Policy{Website: "example.org", Mode: hc.ModeAlways, Difficulty: 2000, ClearanceTTLS: 1800},
	}
	g.PutInForce(st)

	ip := netip.MustParseAddr("203.0.113.10")
	req := httptest.NewRequest(http.MethodGet, "https://example.org/artikel?page=2", nil)
	req.Header.Set("Accept", "text/html")
	req.Header.Set("User-Agent", "Mozilla/5.0 TestBrowser")

	v, ok := g.decide(req, asked(ip, now))
	if !ok || v.result.Answer != hc.AnswerChallenge {
		t.Fatalf("Check = (%+v, %v), want challenge", v, ok)
	}

	rec := httptest.NewRecorder()
	if !serveInterstitial(g, rec, req, v, "example.org", now) {
		t.Fatal("ServeInterstitial returned false")
	}
	if rec.Code != hc.StatusChallenge {
		t.Fatalf("status = %d, want %d", rec.Code, hc.StatusChallenge)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	if got := rec.Header().Get("X-Robots-Tag"); got != "noindex" {
		t.Fatalf("X-Robots-Tag = %q", got)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, scriptCSPHash) {
		t.Fatalf("CSP missing pinned script hash: %q", csp)
	}

	body := rec.Body.String()
	scriptBody := extractScript(t, body)
	sum := sha256.Sum256([]byte(scriptBody))
	gotHash := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	if gotHash != scriptCSPHash {
		t.Fatalf("rendered <script> hash = %s, want scriptCSPHash = %s", gotHash, scriptCSPHash)
	}
	if !strings.Contains(csp, gotHash) {
		t.Fatalf("CSP %q does not authorize rendered <script> hash %s", csp, gotHash)
	}
	salt := extractAttr(t, body, `data-salt="([^"]+)"`)
	chal := extractAttr(t, body, `data-challenge="([^"]+)"`)
	tok := extractAttr(t, body, `name="token" value="([^"]+)"`)

	sol := -1
	for i := 0; i <= 2000; i++ {
		if hc.PoWHash(salt, i) == chal {
			sol = i
			break
		}
	}
	if sol < 0 {
		t.Fatal("could not solve PoW")
	}

	// Submit valid PoW to {prefix}verify.
	verifyPath := st.Prefix + "verify"
	if act, isEp := g.endpointAction(verifyPath); !isEp || act != "verify" {
		t.Fatalf("IsEndpoint(%q) = (%q, %v)", verifyPath, act, isEp)
	}
	form := url.Values{"token": {tok}, "number": {strconv.Itoa(sol)}}.Encode()
	vReq := httptest.NewRequest(http.MethodPost, "https://example.org"+verifyPath, strings.NewReader(form))
	vReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	vReq.Header.Set("User-Agent", "Mozilla/5.0 TestBrowser")
	vRec := httptest.NewRecorder()
	code := g.answerEndpoint(vRec, vReq, "example.org", ip, "verify", now.Add(time.Second))
	if code != http.StatusSeeOther {
		t.Fatalf("verify status = %d, want 303", code)
	}
	if loc := vRec.Header().Get("Location"); loc != "/artikel?page=2" {
		t.Fatalf("redirect = %q, want /artikel?page=2", loc)
	}
	cookies := vRec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != hc.CookieName || !cookies[0].HttpOnly || !cookies[0].Secure {
		t.Fatalf("unexpected cookies: %+v", cookies)
	}

	// Replay of the same token must be rejected.
	rReq := httptest.NewRequest(http.MethodPost, "https://example.org"+verifyPath, strings.NewReader(form))
	rReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rReq.Header.Set("User-Agent", "Mozilla/5.0 TestBrowser")
	if code := g.answerEndpoint(httptest.NewRecorder(), rReq, "example.org", ip, "verify", now.Add(2*time.Second)); code != http.StatusBadRequest {
		t.Fatalf("replay status = %d, want 400", code)
	}

	// Subsequent request with the clearance cookie passes and strips the cookie.
	nextReq := httptest.NewRequest(http.MethodGet, "https://example.org/artikel?page=2", nil)
	nextReq.Header.Set("Accept", "text/html")
	nextReq.Header.Set("User-Agent", "Mozilla/5.0 TestBrowser")
	nextReq.AddCookie(cookies[0])
	nextReq.AddCookie(&http.Cookie{Name: "app_session", Value: "keep"})

	v2, ok := g.decide(nextReq, asked(ip, now.Add(5*time.Second)))
	if !ok || v2.result.Answer != hc.AnswerPass || v2.result.Reason != hc.ReasonClearanceValid {
		t.Fatalf("second Check = (%+v, %v), want pass/clearance_valid", v2, ok)
	}
	stripClearanceCookie(nextReq)
	if _, err := nextReq.Cookie(hc.CookieName); err == nil {
		t.Fatal("clearance cookie was not stripped")
	}
	if c, err := nextReq.Cookie("app_session"); err != nil || c.Value != "keep" {
		t.Fatal("app cookie was unexpectedly modified")
	}

	counts := g.Counts()
	if counts.Served != 1 || counts.Passed != 1 || counts.Invalid != 1 {
		t.Fatalf("unexpected counts: %+v", counts)
	}
}

func TestNoJSContinueFlow(t *testing.T) {
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	g := NewHumanCheckState()
	st := g.Current().clone()
	st.Entries["example.org"] = &humancheck.StoredHumanCheckPolicy{Policy: hc.Policy{Website: "example.org", Mode: hc.ModeAlways}}
	g.PutInForce(st)

	ip := netip.MustParseAddr("203.0.113.10")
	req := httptest.NewRequest(http.MethodGet, "https://example.org/kontakt", nil)
	req.Header.Set("Accept", "text/html")
	req.Header.Set("User-Agent", "Lynx/2.9")
	v, _ := g.decide(req, asked(ip, now))
	rec := httptest.NewRecorder()
	serveInterstitial(g, rec, req, v, "example.org", now)
	tok := extractAttr(t, rec.Body.String(), `name="token" value="([^"]+)"`)

	// Premature submit (before minNoJSContinueAge) redirects back without a clearance cookie.
	earlyForm := url.Values{"token": {tok}}.Encode()
	earlyReq := httptest.NewRequest(http.MethodPost, "https://example.org"+st.Prefix+"continue", strings.NewReader(earlyForm))
	earlyReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	earlyReq.Header.Set("User-Agent", "Lynx/2.9")
	earlyRec := httptest.NewRecorder()
	if code := g.answerEndpoint(earlyRec, earlyReq, "example.org", ip, "continue", now.Add(time.Second)); code != http.StatusSeeOther {
		t.Fatalf("early continue status = %d, want 303", code)
	}
	if loc := earlyRec.Header().Get("Location"); loc != "/kontakt" {
		t.Fatalf("early continue redirect = %q, want /kontakt", loc)
	}
	if cookies := earlyRec.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("early continue unexpectedly set cookies: %+v", cookies)
	}
	if g.Counts().NoJS != 0 || g.Counts().Invalid != 1 {
		t.Fatalf("unexpected counts after early continue: %+v", g.Counts())
	}

	// Fresh challenge submitted after minNoJSContinueAge succeeds and sets the cookie.
	rec2 := httptest.NewRecorder()
	serveInterstitial(g, rec2, req, v, "example.org", now)
	tok2 := extractAttr(t, rec2.Body.String(), `name="token" value="([^"]+)"`)

	form := url.Values{"token": {tok2}}.Encode()
	cReq := httptest.NewRequest(http.MethodPost, "https://example.org"+st.Prefix+"continue", strings.NewReader(form))
	cReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	cReq.Header.Set("User-Agent", "Lynx/2.9")
	cRec := httptest.NewRecorder()
	if code := g.answerEndpoint(cRec, cReq, "example.org", ip, "continue", now.Add(minNoJSContinueAge)); code != http.StatusSeeOther {
		t.Fatalf("continue status = %d, want 303", code)
	}
	if cookies := cRec.Result().Cookies(); len(cookies) != 1 || cookies[0].Name != hc.CookieName {
		t.Fatalf("continue cookies = %+v, want %s", cookies, hc.CookieName)
	}
	if g.Counts().NoJS != 1 {
		t.Fatalf("expected NoJS count 1, got %+v", g.Counts())
	}
}

func TestUnderAttackDisablesNoJSContinue(t *testing.T) {
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	g := NewHumanCheckState()
	st := g.Current().clone()
	st.Entries["example.org"] = &humancheck.StoredHumanCheckPolicy{
		Policy: hc.Policy{
			Website:    "example.org",
			Mode:       hc.ModeOff,
			Difficulty: 2000,
			UnderAttack: hc.UnderAttack{
				Scope: hc.UnderAttackAll,
				Until: now.Add(time.Hour).Format(time.RFC3339),
			},
		},
	}
	g.PutInForce(st)

	ip := netip.MustParseAddr("203.0.113.10")
	req := httptest.NewRequest(http.MethodGet, "https://example.org/kontakt", nil)
	req.Header.Set("Accept", "text/html")
	req.Header.Set("User-Agent", "Mozilla/5.0 TestBrowser")

	// Existing nojs clearance cookie does not bypass Under Attack.
	nojsVal := hc.ClearanceValue(st.ClearanceKey, "example.org", hc.ClearanceNoJS, hc.IPPrefix(ip), "Mozilla/5.0 TestBrowser", now.Add(30*time.Minute))
	reqWithNoJS := req.Clone(req.Context())
	reqWithNoJS.AddCookie(&http.Cookie{Name: hc.CookieName, Value: nojsVal})
	v, ok := g.decide(reqWithNoJS, asked(ip, now))
	if !ok || v.result.Answer != hc.AnswerChallenge || v.result.Reason != hc.ReasonUnderAttack {
		t.Fatalf("Check with nojs cookie during Under Attack = (%+v, %v), want challenge/under_attack", v, ok)
	}

	// Interstitial omits the no-JS continue form and keeps a matching CSP hash.
	rec := httptest.NewRecorder()
	if !serveInterstitial(g, rec, req, v, "example.org", now) {
		t.Fatal("ServeInterstitial returned false")
	}
	body := rec.Body.String()
	if strings.Contains(body, `id="schild-nojs"`) || strings.Contains(body, st.Prefix+"continue") {
		t.Fatal("Under Attack interstitial must not include the no-JS continue form")
	}
	if !strings.Contains(body, "<noscript>") {
		t.Fatal("Under Attack interstitial missing <noscript> notice")
	}
	scriptBody := extractScript(t, body)
	sum := sha256.Sum256([]byte(scriptBody))
	gotHash := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	if gotHash != scriptCSPHash {
		t.Fatalf("Under Attack <script> hash = %s, want %s", gotHash, scriptCSPHash)
	}

	// Direct POST to {prefix}continue during Under Attack is rejected with 403.
	tok := extractAttr(t, body, `name="token" value="([^"]+)"`)
	form := url.Values{"token": {tok}}.Encode()
	cReq := httptest.NewRequest(http.MethodPost, "https://example.org"+st.Prefix+"continue", strings.NewReader(form))
	cReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	cReq.Header.Set("User-Agent", "Mozilla/5.0 TestBrowser")
	cRec := httptest.NewRecorder()
	if code := g.answerEndpoint(cRec, cReq, "example.org", ip, "continue", now.Add(5*time.Second)); code != http.StatusForbidden {
		t.Fatalf("continue during Under Attack status = %d, want 403", code)
	}
	if cookies := cRec.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("rejected continue set cookies: %+v", cookies)
	}
}

// asked is what the gate says of a request of ip for example.org.
func asked(ip netip.Addr, now time.Time) humancheck.HumanCheckRequest {
	return humancheck.HumanCheckRequest{GuardRequest: modules.GuardRequest{Website: "example.org", Client: ip, Time: now}}
}

func serveInterstitial(g *HumanCheckState, w http.ResponseWriter, r *http.Request, v humanCheckDecision, siteLabel string, now time.Time) bool {
	page, ok := g.issueChallenge(r, v, siteLabel, now)
	if ok {
		writeInterstitialPage(w, r, page)
	}
	return ok
}

func extractAttr(t *testing.T, s, pattern string) string {
	t.Helper()
	m := regexp.MustCompile(pattern).FindStringSubmatch(s)
	if len(m) < 2 {
		t.Fatalf("pattern %q not found in body", pattern)
	}
	return m[1]
}

func extractScript(t *testing.T, html string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)<script>(.*?)</script>`).FindStringSubmatch(html)
	if len(m) < 2 {
		t.Fatal("<script> block not found in interstitial body")
	}
	return m[1]
}
