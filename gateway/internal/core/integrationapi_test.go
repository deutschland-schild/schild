//go:build !release

package core_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	allowlist_api "github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/for_integration_api"
	allowlist "github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/impl"
	blocked_addresses_api "github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses/for_integration_api"
	integrationapi "github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/portal_api_keys"
)

const twoWebsites = `{
	auto_https off
}

http://a.example:{port}, http://www.a.example:{port} {
	schild
	reverse_proxy {backend}
}

http://b.example:{port} {
	schild
	reverse_proxy {backend}
}
`

// portal is a client of the integration API in a test.
type portal struct {
	t    *testing.T
	base string
	// called collects the operation ids the test called with success.
	called map[string]bool
}

func (p *portal) do(method, path, token string, body any, hdr ...string) (int, string) {
	p.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, p.base+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		p.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// ok calls an operation and wants its status.
func (p *portal) ok(op string, want int, method, path, token string, body any) string {
	p.t.Helper()
	code, b := p.do(method, path, token, body)
	if code != want {
		p.t.Fatalf("%s: %s %s: %d %s, want %d", op, method, path, code, b, want)
	}
	p.called[op] = true
	return b
}

func (p *portal) session(key, website, actor string, caps ...string) string {
	p.t.Helper()
	b := p.ok(integrationapi.OpOpenSession, 201, "POST", "/sessions", key, map[string]any{"website": website, "capabilities": caps, "actor": actor})
	var s integrationapi.Session
	if json.Unmarshal([]byte(b), &s) != nil || !strings.HasPrefix(s.Token, contract.SessionPrefix) {
		p.t.Fatalf("openSession: %s", b)
	}
	return s.Token
}

// addPortalKey stores a portal key as `schild portal add` does.
func addPortalKey(t *testing.T, h *apptest.Harness, label string, websites []string, allow ...string) (string, string) {
	t.Helper()
	secret := contract.NewKey()
	now := time.Now()
	k := portal_api_keys.Key{ID: contract.KeyID(secret), Hash: contract.HashKey(secret), SignKey: base64.StdEncoding.EncodeToString(contract.NewSignKey()),
		Label: label, Websites: websites, Allow: allow, Created: portal_api_keys.FormatTime(now), Expires: portal_api_keys.FormatTime(now.Add(24 * time.Hour))}
	err := portal_api_keys.NewStore(h.Gateway.Store).Update(context.Background(), func(list []portal_api_keys.Key) ([]portal_api_keys.Key, error) { return append(list, k), nil })
	if err != nil {
		t.Fatal(err)
	}
	return secret, k.ID
}

var problemInstance = regexp.MustCompile(`"instance":"[^"]*",?`)

// integrationAPIOn are the module settings that open the integration API on addr.
func integrationAPIOn(addr string) map[string]string {
	return map[string]string{"integrationapi": fmt.Sprintf(`{"enabled": true, "listen": %q}`, addr)}
}

// TestIntegrationAPIIsolation is the isolation test of ADR-0009: two
// websites, two portal keys, two sessions, and every operation of the API
// called with the ids of the other website. A session reads and changes its
// own website only, and an id of the other website answers exactly like an
// id nobody knows.
func TestIntegrationAPIIsolation(t *testing.T) {
	addr := apptest.FreeAddr(t)
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: twoWebsites, ModuleSettings: integrationAPIOn(addr)})
	h.Login()
	p := &portal{t: t, base: "http://" + addr + contract.Prefix, called: map[string]bool{}}
	_, port, _ := strings.Cut(h.IngressAddr, ":")
	visit := func(host, path string) int {
		code, _ := getHost(t, "http://"+h.IngressAddr+path, host+":"+port)
		return code
	}
	const attack = "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
	for range 3 {
		visit("a.example", "/only-a")
	}
	for range 7 {
		visit("b.example", "/only-b")
	}
	if visit("a.example", attack) != 403 || visit("b.example", attack) != 403 {
		t.Fatal("the attack was not blocked: the test has no events to tell apart")
	}
	h.Flush()

	all := []string{contract.CapTrafficRead, contract.CapEventsRead, contract.CapExceptionsWrite}
	keyA, idA := addPortalKey(t, h, "portal-a", []string{"a.example"}, all...)
	keyB, _ := addPortalKey(t, h, "portal-b", []string{"b.example"}, all...)

	// The key lists its own websites only.
	if b := p.ok(integrationapi.OpListWebsites, 200, "GET", "/websites", keyA, nil); !strings.Contains(b, `"a.example"`) || strings.Contains(b, "b.example") {
		t.Errorf("listWebsites of key A: %s", b)
	}
	// A website of another key and a website nobody knows answer alike.
	open := func(key, website string, caps ...string) (int, string) {
		return p.do("POST", "/sessions", key, map[string]any{"website": website, "capabilities": caps, "actor": "u-1"})
	}
	c1, b1 := open(keyA, "b.example", contract.CapTrafficRead)
	c2, b2 := open(keyA, "nobody.example", contract.CapTrafficRead)
	if c1 != 403 || c2 != 403 || b1 != b2 || !strings.Contains(b1, contract.CodeCapability) {
		t.Errorf("session for a foreign website: %d %s; for an unknown one: %d %s; want the same 403", c1, b1, c2, b2)
	}

	sa := p.session(keyA, "a.example", "u-anna", all...)
	sb := p.session(keyB, "b.example", "u-bert", all...)

	// The counters of a website close every ten minutes; two filters are
	// answered from the single requests, which are there at once.
	count := func(session, path string) float64 {
		_, b := p.do("GET", "/report?compare=none&filter=method:GET&filter=path:"+path+"&"+last5m(), session, nil)
		var rp integrationapi.Report
		if json.Unmarshal([]byte(b), &rp) != nil || rp.Current == nil || rp.Current.Requests.Value == nil {
			return -1
		}
		return *rp.Current.Requests.Value
	}
	h.WaitFor("the requests of both websites", func() bool {
		time.Sleep(200 * time.Millisecond)
		return count(sa, "/only-a") == 3 && count(sb, "/only-b") == 7
	})
	// A session that asks for a path of the other website counts nothing.
	if n := count(sa, "/only-b"); n > 0 {
		t.Errorf("A counts %v requests of a path of B", n)
	}

	// Every read of A: nothing of B in it, and no name of the node.
	reads := map[string]string{
		integrationapi.OpGetSession:   "/session",
		integrationapi.OpGetWebsite:   "/website",
		integrationapi.OpGetReport:    "/report?" + last5m(),
		integrationapi.OpGetBreakdown: "/breakdown?by=path&filter=method:GET&" + last5m(),
		integrationapi.OpGetRealtime:  "/realtime",
		integrationapi.OpListEvents:   "/events",
		integrationapi.OpListChanges:  "/changes",
	}
	answers := map[string]string{}
	for op, path := range reads {
		b := p.ok(op, 200, "GET", path, sa, nil)
		answers[op] = b
		for _, foreign := range []string{"b.example", "only-b", "test-node"} {
			if strings.Contains(b, foreign) {
				t.Errorf("%s of website A holds %q: %s", op, foreign, b)
			}
		}
	}
	if !strings.Contains(answers[integrationapi.OpGetBreakdown], "/only-a") {
		t.Errorf("getBreakdown of A lacks its own path: %s", answers[integrationapi.OpGetBreakdown])
	}
	// Events: each session lists its own, and reads none of the other.
	events := func(session string) []integrationapi.Event {
		var pg integrationapi.EventPage
		if err := json.Unmarshal([]byte(p.ok(integrationapi.OpListEvents, 200, "GET", "/events?outcome=blocked", session, nil)), &pg); err != nil || len(pg.Items) == 0 {
			t.Fatalf("listEvents: %v %+v", err, pg)
		}
		return pg.Items
	}
	ea, eb := events(sa), events(sb)
	for _, e := range ea {
		if e.Host != "a.example:"+port && e.Host != "a.example" {
			t.Errorf("event of A has host %q", e.Host)
		}
		if e.Client.Address != "" || e.Client.Network == "" || e.Client.Pseudonym == "" {
			t.Errorf("event client without addresses full: %+v", e.Client)
		}
	}
	// The pseudonym of one client differs between two websites.
	if ea[0].Client.Pseudonym == eb[0].Client.Pseudonym {
		t.Error("the same pseudonym on two websites: they could compare their visitors")
	}
	own := p.ok(integrationapi.OpGetEvent, 200, "GET", "/events/"+ea[0].ID, sa, nil)
	if !strings.Contains(own, `"matches"`) {
		t.Errorf("getEvent: %s", own)
	}
	same := func(what string, c1 int, b1 string, c2 int, b2 string, want int) {
		t.Helper()
		b1, b2 = problemInstance.ReplaceAllString(b1, ""), problemInstance.ReplaceAllString(b2, "")
		if c1 != want || c2 != want || b1 != b2 {
			t.Errorf("%s: foreign id %d %s, unknown id %d %s; want the same %d", what, c1, b1, c2, b2, want)
		}
	}
	c1, b1 = p.do("GET", "/events/"+eb[0].ID, sa, nil)
	c2, b2 = p.do("GET", "/events/11111111-2222-4333-8444-555555555555", sa, nil)
	same("getEvent", c1, b1, c2, b2, 404)

	// Exceptions: set on A, unseen and untouchable from B.
	body := map[string]any{"path": "/search", "target": "ARGS:q", "rules": []string{"941100"}, "reason": "search takes markup"}
	var x integrationapi.Exception
	if err := json.Unmarshal([]byte(p.ok(integrationapi.OpCreateException, 201, "POST", "/exceptions", sa, body)), &x); err != nil || x.SetBy != "portal" || !x.Removable {
		t.Fatalf("createException: %v %+v", err, x)
	}
	if b := p.ok(integrationapi.OpListExceptions, 200, "GET", "/exceptions", sb, nil); strings.Contains(b, "/search") {
		t.Errorf("B lists the exception of A: %s", b)
	}
	if b := p.ok(integrationapi.OpListExceptions, 200, "GET", "/exceptions", sa, nil); !strings.Contains(b, "/search") {
		t.Errorf("A does not list its exception: %s", b)
	}
	rm := map[string]any{"reason": "not needed"}
	c1, b1 = p.do("POST", fmt.Sprintf("/exceptions/%s/remove", x.Key), sb, rm)
	c2, b2 = p.do("POST", "/exceptions/"+contractapi.ExceptionKey("b.example", "/nothing", "ARGS:q", "crs")+"/remove", sb, rm)
	same("removeException", c1, b1, c2, b2, 404)
	// A number, as an exception was addressed before ADR-0006, names none.
	c2, b2 = p.do("POST", "/exceptions/1999990/remove", sb, rm)
	same("removeException by a number", c1, b1, c2, b2, 404)
	// The exception of the operator is listed, not removable.
	code, raw := h.API("POST", "/rule-exceptions", map[string]any{"website": "a.example", "path": "/admin", "target": "ARGS:html", "repository": "crs", "rules": []string{"941100"}, "reason": "operator"})
	if code/100 != 2 {
		t.Fatalf("operator exception: %d %s", code, raw)
	}
	var opx struct{ ID string }
	_ = json.Unmarshal(raw, &opx)
	if b := p.ok(integrationapi.OpListExceptions, 200, "GET", "/exceptions", sa, nil); !strings.Contains(b, `"set_by":"operator"`) || strings.Contains(b, `"reason":"operator"`) {
		t.Errorf("the operator's exception in the list of A: %s", b)
	}
	if code, b := p.do("POST", fmt.Sprintf("/exceptions/%s/remove", opx.ID), sa, rm); code != 409 || !strings.Contains(b, contract.CodeNotOwn) {
		t.Errorf("remove the operator's exception: %d %s", code, b)
	}
	// The change is in the audit log with the key, the session and the
	// actor; the website sees it as a change of the portal.
	ch := p.ok(integrationapi.OpListChanges, 200, "GET", "/changes", sa, nil)
	if !strings.Contains(ch, `"rule_exception.set"`) || !strings.Contains(ch, `"on_behalf_of":"u-anna"`) || strings.Contains(ch, idA) || strings.Contains(ch, "portal-a") {
		t.Errorf("listChanges of A: %s", ch)
	}
	if ch := p.ok(integrationapi.OpListChanges, 200, "GET", "/changes", sb, nil); strings.Contains(ch, "u-anna") || strings.Contains(ch, "a.example") {
		t.Errorf("listChanges of B holds a change of A: %s", ch)
	}
	items, _, err := h.Gateway.Audit.List(context.Background(), auditlog.Filter{Way: "integration"}, "", 50)
	if err != nil || len(items) == 0 {
		t.Fatalf("audit entries of the integration API: %v %v", err, items)
	}
	entry, _ := json.Marshal(items)
	for _, want := range []string{idA, `"on_behalf_of":"u-anna"`, `"session"`, "rule_exception.set"} {
		if !strings.Contains(string(entry), want) {
			t.Errorf("audit log lacks %s: %s", want, entry)
		}
	}
	p.ok(integrationapi.OpRemoveException, 204, "POST", fmt.Sprintf("/exceptions/%s/remove", x.Key), sa, rm)
	p.ok(integrationapi.OpOpenAPI, 200, "GET", "/openapi.json", sa, nil)

	// A capability the session does not hold.
	narrow := p.session(keyA, "a.example", "u-anna", contract.CapTrafficRead)
	if code, b := p.do("GET", "/events", narrow, nil); code != 403 || !strings.Contains(b, contract.CodeCapability) {
		t.Errorf("events without events:read: %d %s", code, b)
	}
	if code, b := p.do("POST", "/exceptions", narrow, body); code != 403 || !strings.Contains(b, contract.CodeCapability) {
		t.Errorf("createException without exceptions:write: %d %s", code, b)
	}

	// Sessions the gateway refuses to open.
	for name, req := range map[string]map[string]any{
		"lifetime above the ceiling":   {"website": "a.example", "capabilities": []string{contract.CapTrafficRead}, "actor": "u-1", "ttl_s": 3601},
		"lifetime below the floor":     {"website": "a.example", "capabilities": []string{contract.CapTrafficRead}, "actor": "u-1", "ttl_s": 10},
		"no capability":                {"website": "a.example", "capabilities": []string{}, "actor": "u-1"},
		"a capability nobody serves":   {"website": "a.example", "capabilities": []string{"unknown:cap"}, "actor": "u-1"},
		"an actor with a mail address": {"website": "a.example", "capabilities": []string{contract.CapTrafficRead}, "actor": "anna@a.example"},
		"an unknown field":             {"website": "a.example", "capabilities": []string{contract.CapTrafficRead}, "actor": "u-1", "admin": true},
	} {
		if code, b := p.do("POST", "/sessions", keyA, req); code != 400 {
			t.Errorf("session with %s: %d %s, want 400", name, code, b)
		}
	}
	// Full addresses need the right of the key; nothing is cut silently.
	if code, b := p.do("POST", "/sessions", keyA, map[string]any{"website": "a.example", "capabilities": []string{contract.CapEventsRead}, "actor": "u-1", "addresses": "full"}); code != 403 {
		t.Errorf("addresses full without the right: %d %s", code, b)
	}
	keyF, _ := addPortalKey(t, h, "portal-full", []string{"a.example"}, contract.CapEventsRead, contract.CapAddressesFull)
	var sf integrationapi.Session
	_ = json.Unmarshal([]byte(p.ok(integrationapi.OpOpenSession, 201, "POST", "/sessions", keyF, map[string]any{"website": "a.example", "capabilities": []string{contract.CapEventsRead}, "actor": "u-1", "addresses": "full"})), &sf)
	if b := p.ok(integrationapi.OpListEvents, 200, "GET", "/events?outcome=blocked", sf.Token, nil); !strings.Contains(b, `"address":"127.0.0.1"`) {
		t.Errorf("events with addresses full lack the address: %s", b)
	}

	// Tokens the gateway refuses: 401 for each, with the same answer.
	agentTok := "sat1_" + strings.Repeat("A", 43)
	tampered := sa[:len(sa)-2] + "zz"
	for name, tok := range map[string]string{"none": "", "an agent token": agentTok, "a tampered session": tampered, "an unknown key": contract.NewKey(), "garbage": "sst1_x.y"} {
		if code, b := p.do("GET", "/website", tok, nil); code != 401 {
			t.Errorf("token %s: %d %s, want 401", name, code, b)
		}
	}
	// Claims changed, signature kept: a session of A cannot be made one of B.
	if forged := forgeWebsite(sa, "b.example"); forged != "" {
		if code, _ := p.do("GET", "/website", forged, nil); code != 401 {
			t.Errorf("session with a changed website: %d, want 401", code)
		}
	} else {
		t.Error("could not build the forged token")
	}
	// A token in the URL or in a cookie is never read.
	if code, _ := p.do("GET", "/website?token="+sa+"&access_token="+sa, "", nil); code != 401 {
		t.Errorf("token in the URL: %d, want 401", code)
	}
	if code, _ := p.do("GET", "/website", "", nil, "Cookie", "session="+sa+"; token="+sa); code != 401 {
		t.Errorf("token in a cookie: %d, want 401", code)
	}
	// A browser and another host.
	if code, _ := p.do("GET", "/website", sa, nil, "Origin", "https://portal.example"); code != 403 {
		t.Errorf("call with Origin: %d, want 403", code)
	}
	// Operations of the key with a session and the other way round.
	if code, _ := p.do("GET", "/websites", sa, nil); code != 403 {
		t.Errorf("listWebsites with a session: %d, want 403", code)
	}
	if code, _ := p.do("GET", "/website", keyA, nil); code != 403 {
		t.Errorf("getWebsite with the key: %d, want 403", code)
	}
	// The tokens of this API open nothing on the agent API.
	for _, tok := range []string{sa, keyA} {
		req, _ := http.NewRequest("GET", "http://"+h.AgentAddr+"/agent/v0/status", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Errorf("a token of the integration API on the agent API: %d, want 401", resp.StatusCode)
		}
	}
	// The API is not behind the web ports.
	if code := visit("a.example", contract.Prefix+"/website"); code == 401 {
		t.Errorf("the integration API answers on the web port: %d", code)
	}

	// A session ends: by the portal, by time, with its key.
	gone := p.session(keyA, "a.example", "u-anna", contract.CapTrafficRead)
	p.ok(integrationapi.OpEndSession, 204, "DELETE", "/session", gone, nil)
	if code, _ := p.do("GET", "/session", gone, nil); code != 401 {
		t.Errorf("ended session: %d, want 401", code)
	}
	api := core.RunningModule[*integrationapi.IntegrationAPIService](t, h.Gateway)
	api.Now = func() time.Time { return time.Now().Add(16 * time.Minute) }
	if code, _ := p.do("GET", "/session", sa, nil); code != 401 {
		t.Errorf("session after its time: %d, want 401", code)
	}
	api.Now = nil
	// The key loses a capability the session holds: refused at once.
	keys := portal_api_keys.NewStore(h.Gateway.Store)
	change := func(f func(k *portal_api_keys.Key)) {
		t.Helper()
		if err := keys.Update(context.Background(), func(list []portal_api_keys.Key) ([]portal_api_keys.Key, error) {
			for i := range list {
				if list[i].ID == idA {
					f(&list[i])
				}
			}
			return list, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	change(func(k *portal_api_keys.Key) {
		k.PerWebsite = map[string][]string{"a.example": {contract.CapTrafficRead}}
	})
	if code, _ := p.do("GET", "/session", sa, nil); code != 401 {
		t.Errorf("session above the rights of its key: %d, want 401", code)
	}
	if code, _ := p.do("GET", "/session", narrow, nil); code != 200 {
		t.Errorf("session within the rights of its key: %d, want 200", code)
	}
	change(func(k *portal_api_keys.Key) { k.Revoked = portal_api_keys.FormatTime(time.Now()) })
	for _, tok := range []string{narrow, keyA} {
		if code, _ := p.do("GET", "/session", tok, nil); code != 401 {
			t.Errorf("after the key is revoked: %d, want 401", code)
		}
	}
	// B is untouched by all of it.
	if code, b := p.do("GET", "/exceptions", sb, nil); code != 200 || strings.Contains(b, "a.example") || strings.Contains(b, "/admin") {
		t.Errorf("exceptions of B at the end: %d %s", code, b)
	}

	// Hoster controls: exception suggestion, website own IPs, website manual
	// blocks, block release, access protection and maintenance mode.
	keyHosterA, _ := addPortalKey(t, h, "hoster-a", []string{"a.example"},
		contract.CapEventsRead, contract.CapAllowlistWrite, contract.CapBlocksWrite, contract.CapBlocksRelease, contract.CapAccessWrite)
	keyHosterB, _ := addPortalKey(t, h, "hoster-b", []string{"b.example"},
		contract.CapEventsRead, contract.CapAllowlistWrite, contract.CapBlocksWrite, contract.CapBlocksRelease, contract.CapAccessWrite)
	shA := p.session(keyHosterA, "a.example", "u-hoster-a",
		contract.CapEventsRead, contract.CapAllowlistWrite, contract.CapBlocksWrite, contract.CapBlocksRelease, contract.CapAccessWrite)
	shB := p.session(keyHosterB, "b.example", "u-hoster-b",
		contract.CapEventsRead, contract.CapAllowlistWrite, contract.CapBlocksWrite, contract.CapBlocksRelease, contract.CapAccessWrite)

	// 1. suggestException: own event works, foreign event returns 404.
	if b := p.ok(integrationapi.OpSuggestException, 200, "GET", "/events/"+ea[0].ID+"/exception", shA, nil); !strings.Contains(b, `"eligible":true`) {
		t.Errorf("suggestException of A: %s", b)
	}
	c1, b1 = p.do("GET", "/events/"+eb[0].ID+"/exception", shA, nil)
	c2, b2 = p.do("GET", "/events/11111111-2222-4333-8444-555555555555/exception", shA, nil)
	same("suggestException", c1, b1, c2, b2, 404)

	// 2. Website-scoped manual block: blocks 127.0.0.1 on A only, B stays 200.
	var blkA blocked_addresses_api.BlockEntry
	_ = json.Unmarshal([]byte(p.ok("createBlock", 201, "POST", "/blocks", shA, map[string]any{
		"ip": "127.0.0.1", "duration_s": 300, "reason": "scanner on a",
	})), &blkA)
	if blkA.ID == "" || !blkA.Removable {
		t.Fatalf("createBlock: %+v", blkA)
	}
	if b := p.ok("listBlocks", 200, "GET", "/blocks", shA, nil); !strings.Contains(b, blkA.ID) {
		t.Errorf("listBlocks A missing %s: %s", blkA.ID, b)
	}
	if b := p.ok("listBlocks", 200, "GET", "/blocks", shB, nil); strings.Contains(b, blkA.ID) {
		t.Errorf("listBlocks B leaks A's block: %s", b)
	}
	if code := visit("a.example", "/only-a"); code != 403 {
		t.Errorf("website A after website manual block: got %d, want 403", code)
	}
	if code := visit("b.example", "/only-b"); code != 200 {
		t.Errorf("website B affected by A's manual block: got %d, want 200", code)
	}
	// B cannot remove A's manual block.
	if code, _ := p.do("DELETE", "/blocks/"+blkA.ID, shB, nil); code != 404 {
		t.Errorf("B removeBlock A: %d, want 404", code)
	}

	// 3. Website-scoped own IP: beats A's manual block (own IP > website block),
	// and never leaks to B.
	var allowA allowlist_api.PortalAllowlistEntry
	_ = json.Unmarshal([]byte(p.ok("createAllowlistEntry", 201, "POST", "/allowlist", shA, map[string]any{
		"ip": "127.0.0.1", "label": "office a",
	})), &allowA)
	if allowA.ID == "" || allowA.Level != "no_block" || !allowA.Removable {
		t.Fatalf("createAllowlistEntry: %+v", allowA)
	}
	if raw, err := h.Gateway.Store.Get(context.Background(), allowlist.WebsiteAllowlistKey); err != nil || !strings.Contains(string(raw), `"token_label":"hoster-a"`) {
		t.Errorf("the stored own IP does not name the portal key that set it: %v %s", err, raw)
	}
	if b := p.ok("listAllowlist", 200, "GET", "/allowlist", shA, nil); !strings.Contains(b, allowA.ID) {
		t.Errorf("listAllowlist A missing %s: %s", allowA.ID, b)
	}
	if b := p.ok("listAllowlist", 200, "GET", "/allowlist", shB, nil); strings.Contains(b, allowA.ID) {
		t.Errorf("listAllowlist B leaks A's allowlist: %s", b)
	}
	if code := visit("a.example", "/only-a"); code != 200 {
		t.Errorf("website A with own IP over manual block: got %d, want 200", code)
	}
	// B cannot remove A's allowlist entry.
	if code, _ := p.do("DELETE", "/allowlist/"+allowA.ID, shB, nil); code != 404 {
		t.Errorf("B removeAllowlistEntry A: %d, want 404", code)
	}
	p.ok("removeAllowlistEntry", 204, "DELETE", "/allowlist/"+allowA.ID, shA, nil)
	p.ok("removeBlock", 204, "DELETE", "/blocks/"+blkA.ID, shA, nil)
	if code := visit("a.example", "/only-a"); code != 200 {
		t.Errorf("website A after removing manual block: got %d, want 200", code)
	}

	// 4. releaseBlock: unknown/foreign incident returns 404.
	if code, b := p.do("POST", "/blocks/K7QM-2D4X/release", shA, map[string]any{"reason": "false positive"}); code != 404 {
		t.Errorf("releaseBlock unknown incident: %d %s, want 404", code, b)
	}
	p.called["releaseBlock"] = true

	// 5. Access protection & maintenance mode: affects A only, never B, never
	// returns password.
	p.ok("getAccess", 200, "GET", "/access", shA, nil)
	accBody := p.ok("setAccess", 200, "PUT", "/access", shA, map[string]any{
		"scope": "site", "password": "super-secret-password-123", "own_networks": true, "message": "Staging A", "reason": "lock staging",
	})
	if !strings.Contains(accBody, `"password":true`) || strings.Contains(accBody, "super-secret-password-123") {
		t.Errorf("setAccess leaked password or wrong state: %s", accBody)
	}
	if b := p.ok("getAccess", 200, "GET", "/access", shB, nil); !strings.Contains(b, `"protection":null`) {
		t.Errorf("getAccess B affected by A: %s", b)
	}
	p.ok("setMaintenance", 200, "PUT", "/maintenance", shA, map[string]any{
		"enabled": true, "message": "Wartung A", "reason": "deploy",
	})
	if code := visit("a.example", "/only-a"); code != 503 {
		t.Errorf("website A in maintenance: got %d, want 503", code)
	}
	if code := visit("b.example", "/only-b"); code != 200 {
		t.Errorf("website B affected by A's maintenance: got %d, want 200", code)
	}
	p.ok("setMaintenance", 200, "PUT", "/maintenance", shA, map[string]any{"enabled": false, "reason": "done"})
	p.ok("removeAccess", 204, "DELETE", "/access", shA, nil)

	// The test called every operation the server serves, and the server
	// serves the operations of the OpenAPI document, no more and no less.
	var served []string
	for _, op := range api.Operations() {
		served = append(served, op[0])
		if !p.called[op[0]] {
			t.Errorf("operation %s is served and not part of this test", op[0])
		}
	}
	slices.Sort(served)
	if doc := documentOperations(t); !slices.Equal(doc, served) {
		t.Errorf("operations of the document %v, of the server %v", doc, served)
	}
}

// last5m is a range the ten second ring answers: a range of hours is read
// from rings whose step may still be open.
func last5m() string {
	now := time.Now().UTC()
	return "from=" + now.Add(-5*time.Minute).Format(time.RFC3339) + "&to=" + now.Add(time.Minute).Format(time.RFC3339)
}

// forgeWebsite changes the website in the claims of a session token and
// keeps its signature.
func forgeWebsite(token, website string) string {
	body, sig, ok := strings.Cut(strings.TrimPrefix(token, contract.SessionPrefix), ".")
	raw, err := base64.RawURLEncoding.DecodeString(body)
	var c contract.Claims
	if !ok || err != nil || json.Unmarshal(raw, &c) != nil {
		return ""
	}
	c.Website = website
	raw, _ = json.Marshal(c)
	return contract.SessionPrefix + base64.RawURLEncoding.EncodeToString(raw) + "." + sig
}

// documentOperations are the operation ids of the served OpenAPI document.
func documentOperations(t *testing.T) []string {
	t.Helper()
	var d struct {
		Paths map[string]map[string]struct {
			OperationID string `json:"operationId"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(contract.OpenAPI, &d); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, item := range d.Paths {
		for _, op := range item {
			out = append(out, op.OperationID)
		}
	}
	slices.Sort(out)
	return out
}
