//go:build !release

package caddyplugin

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/crowdsec"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/feature/waf/ruleset"
	"github.com/deutschland-schild/schild/gateway/feature/waf/waftest"
)

const attack = "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"

// attackers sends attacks and harmless requests without a pause, each from an
// address of its own, so that only the rules can block one.
type attackers struct {
	addr                     string
	client                   http.Client
	n, blocked, served, lost atomic.Int64
	mu                       sync.Mutex
	other                    map[string]int // answers that are neither
	stop                     chan struct{}
	wg                       sync.WaitGroup
}

func startAttackers(addr string) *attackers {
	a := &attackers{addr: addr, other: map[string]int{}, stop: make(chan struct{}), client: http.Client{Timeout: 20 * time.Second}}
	for range 4 {
		a.wg.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-a.stop:
					return
				default:
				}
				if i%4 == 3 {
					a.send("/hello", http.StatusOK, &a.served)
				} else {
					a.send(attack, http.StatusForbidden, &a.blocked)
				}
			}
		})
	}
	return a
}

func (a *attackers) send(path string, want int, count *atomic.Int64) {
	n := a.n.Add(1)
	resp, err := visit(&a.client, a.addr, path, fmt.Sprintf("%d.%d.%d.7", 20+n%80, n/80%250, n/20000))
	if err != nil {
		a.lost.Add(1) // no listener yet, or a connection Caddy closed: nothing passed
		return
	}
	if resp == want {
		count.Add(1)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.other[fmt.Sprintf("%s: %d", path, resp)]++
}

func (a *attackers) end() {
	close(a.stop)
	a.wg.Wait()
}

func visit(c *http.Client, addr, path, ip string) (int, error) {
	req, err := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
	if err != nil {
		return 0, err
	}
	req.Host = "a.example.test"
	req.Header.Set("X-Forwarded-For", ip)
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0")
	req.Header.Set("Accept", "text/html")
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, nil
}

// TestNoAttackPassesAReload: attacks arrive while the gateway starts, during
// reloads, while a load fails and while the rules are built anew. The backend
// sees none of them, and once the gateway runs each one is blocked by a rule.
func TestNoAttackPassesAReload(t *testing.T) {
	s := writeIngress(t, "a.example.test")
	var passed atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			passed.Add(1)
		}
		_, _ = io.WriteString(w, "app ok")
	}))
	t.Cleanup(backend.Close)
	s.backend = backend.Listener.Addr().String()
	s.write(s.caddyfile, s.text("a.example.test"))

	early := startAttackers(s.addr)
	s.start(s.dir)
	early.end()

	a := startAttackers(s.addr)
	for i := range 12 {
		cfg, err := s.adapt()
		if err != nil {
			t.Fatal(err)
		}
		change := func() {
			// The rules are built and swapped while both configs are there.
			if _, err := wafOf(t, s).SetEnforcementMode(t.Context(), rules.RepoCrowdsec, []rules.EnforcementMode{rules.EnforcementBlock, rules.EnforcementDetect}[i%2], false, ruleset.Actor{Kind: author.Dashboard}); err != nil {
				t.Error(err)
			}
		}
		if i%3 == 2 {
			refusedWith(t, cfg, change)
		} else if err := loadWith(t, cfg, change); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	a.end()
	t.Logf("%d attacks blocked, %d requests served, %d without an answer", a.blocked.Load(), a.served.Load(), a.lost.Load())
	if n := passed.Load(); n != 0 {
		t.Errorf("%d attacks reached the backend", n)
	}
	if len(a.other) != 0 {
		t.Errorf("other answers: %v", a.other)
	}
	if a.blocked.Load() < 50 || a.served.Load() < 10 {
		t.Error("too few requests for a test")
	}
}

// wafOf is the module of the gateway that runs now.
func wafOf(t *testing.T, s *ingressSite) *waftest.WAFService {
	t.Helper()
	for _, m := range s.app.RunningModules() {
		if w, ok := m.(*waftest.WAFService); ok {
			return w
		}
	}
	t.Fatal("the gateway runs no schild.waf")
	return nil
}

// TestRulesChangedDuringAReload: while a new config loads, the dashboard
// changes a rule state, SIGHUP reads rules.d and the hub has an update. All of
// it holds afterwards, when the new config runs and also when its load fails.
func TestRulesChangedDuringAReload(t *testing.T) {
	for name, fails := range map[string]bool{"loaded": false, "refused": true} {
		t.Run(name, func(t *testing.T) {
			var count atomic.Int64
			count.Store(200)
			hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(hubIndex(int(count.Load()))) }))
			t.Cleanup(hub.Close)
			t.Setenv(crowdsec.TestURLEnv, hub.URL)
			s := writeIngress(t, "a.example.test")
			dir := filepath.Join(s.dir, "rules.d")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			s.modules = map[string]string{"waf": fmt.Sprintf(`{"local": {"dir": %q}}`, dir)}
			s.start(s.dir)
			before := wafOf(t, s)
			get := func(path, ip string) int {
				t.Helper()
				code, err := visit(http.DefaultClient, s.addr, path, ip)
				if err != nil {
					t.Fatal(err)
				}
				return code
			}
			if got := []int{get(attack, "20.1.0.1"), get("/stop-here", "20.2.0.1")}; got[0] != 403 || got[1] != 200 {
				t.Fatalf("before the reload: %v", got)
			}
			withoutWaitingPage(t, s.dir)
			cfg, err := s.adapt()
			if err != nil {
				t.Fatal(err)
			}
			change := func() {
				if _, err := before.SetEnforcementMode(t.Context(), rules.RepoCRS, rules.EnforcementDetect, false, ruleset.Actor{Kind: author.Dashboard}); err != nil {
					t.Error(err)
				}
				s.write(filepath.Join(dir, "a.conf"), `SecRule REQUEST_URI "@beginsWith /stop-here" "id:1000001,phase:1,deny,status:403,log"`+"\n")
				before.ReloadOnSignal(t.Context())
				before.RuleRegistry.Hub().Check(t.Context())
			}
			if fails {
				refusedWith(t, cfg, change)
			} else if err := loadWith(t, cfg, change); err != nil {
				t.Fatal(err)
			}
			after := wafOf(t, s)
			if (after == before) != fails {
				t.Errorf("same module after the reload: %v", after == before)
			}
			if got := []int{get(attack, "20.3.0.1"), get("/stop-here", "20.4.0.1")}; got[0] != 200 || got[1] != 403 {
				t.Errorf("after the reload: crs in detect and a local rule: %v, want [200 403]", got)
			}
			v, err := after.Repository(rules.RepoCrowdsec)
			if err != nil || v.Crowdsec.SetSource != crowdsec.SetStored {
				t.Errorf("the update of the hub is gone: %+v, %v", v.Crowdsec, err)
			}
			if gateIn(s.app).WaitingPage() != fails {
				t.Error("the reload did not do what the test expects")
			}
			s.recorded("system:sighup")
			// The loop of the hub runs on: a repository that is switched on asks
			// the hub soon, and the audit log records what came.
			count.Store(201)
			for _, state := range []rules.EnforcementMode{rules.EnforcementOff, rules.EnforcementDetect} {
				if _, err := after.SetEnforcementMode(t.Context(), rules.RepoCrowdsec, state, false, ruleset.Actor{Kind: author.Dashboard}); err != nil {
					t.Fatal(err)
				}
			}
			s.recorded("system:hub_update")
		})
	}
}

// recorded waits for the audit entry of a system operation.
func (s *ingressSite) recorded(operation string) {
	s.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		entries, _, err := moduleIn[audit_log.AuditLog](s.app).List(s.t.Context(), audit_log.Filter{}, "", audit_log.MaxPage)
		if err != nil {
			s.t.Fatal(err)
		}
		for _, e := range entries {
			if b, _ := json.Marshal(e); strings.Contains(string(b), `"`+operation+`"`) {
				return
			}
		}
		if time.Now().After(deadline) {
			s.t.Fatalf("no audit entry of %s", operation)
		}
	}
}

// hubIndex is an index of the hub with n rules. A real one has about 200.
func hubIndex(n int) []byte {
	items, members := map[string]any{}, []string{}
	for i := range n {
		name := fmt.Sprintf("crowdsecurity/vpatch-test-%d", i)
		y := fmt.Sprintf("name: %s\ndescription: Detects a test exploit\nrules:\n  - and:\n      - zones: [URI]\n        transform: [lowercase]\n        match: { type: contains, value: /vulnerable/%d }\nlabels:\n  label: Test rule\n  classification:\n    - cve.CVE-2026-0001\n", name, i)
		sum := sha256.Sum256([]byte(y))
		items[name] = map[string]any{"path": "appsec-rules/" + name + ".yaml", "version": "0.1", "content": base64.StdEncoding.EncodeToString([]byte(y)),
			"versions": map[string]any{"0.1": map[string]any{"digest": hex.EncodeToString(sum[:])}}}
		members = append(members, name)
	}
	b, _ := json.Marshal(map[string]any{"appsec-rules": items, "collections": map[string]any{crowdsec.Collection: map[string]any{"appsec-rules": members}}})
	return b
}
