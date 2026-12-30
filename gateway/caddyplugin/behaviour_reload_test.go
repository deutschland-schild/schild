//go:build !release

package caddyplugin

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour/behaviourtest"
	"github.com/deutschland-schild/schild/gateway/feature/storage/storagetest"
)

// behaviourOf is the module of the gateway that runs now.
func behaviourOf(t *testing.T, s *ingressSite) *behaviourtest.BehaviourService {
	t.Helper()
	for _, m := range s.app.RunningModules() {
		if b, ok := m.(*behaviourtest.BehaviourService); ok {
			return b
		}
	}
	t.Fatal("the gateway runs no schild.behaviour")
	return nil
}

// failedLogin sends a login that the backend answers with the form again.
func failedLogin(t *testing.T, addr, ip string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/wp-login.php", strings.NewReader("log=admin&pwd=wrong"))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "a.example.test"
	req.Header.Set("X-Forwarded-For", ip)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0")
	req.Header.Set("Accept", "text/html")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// TestNoReloadLosesABlockOrACount: a blocked client, and one that used up its
// rate limit, send requests during reloads and while loads fail. None reaches
// the backend. What was counted before still counts afterwards: the failed logins
// before a reload and those after it add up to a block.
func TestNoReloadLosesABlockOrACount(t *testing.T) {
	const blocked, limited, guessing, slow = "20.0.0.1", "20.0.1.1", "20.0.2.1", "20.0.3.1"
	s := writeIngress(t, "a.example.test")
	var passed atomic.Int64
	var watch atomic.Bool
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if watch.Load() && (strings.Contains(r.Header.Get("X-Forwarded-For"), blocked) || strings.Contains(r.Header.Get("X-Forwarded-For"), limited)) {
			passed.Add(1)
		}
		_, _ = io.WriteString(w, "app ok")
	}))
	t.Cleanup(backend.Close)
	s.backend = backend.Listener.Addr().String()
	s.write(s.caddyfile, s.text("a.example.test"))
	s.modules = map[string]string{"behaviour": `{"presets": ["wordpress"], "scenarios": {"login_bruteforce": {"mode": "block"}}, "rate_limits": [{"id": "form", "route": "/form", "limit": 3, "window": "1h", "burst": 3, "mode": "block"}]}`}
	s.start(s.dir)
	// The scenarios act only after the learning period.
	if err := storagetest.MoveFirstStart(t.Context(), databaseOf(s.app), time.Now().Add(-30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, m := range s.app.RunningModules() {
		if m, ok := m.(modules.ComesIntoForce); ok {
			m.ComeIntoForce(t.Context())
		}
	}
	get := func(path, ip string) int {
		t.Helper()
		code, err := visit(http.DefaultClient, s.addr, path, ip)
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	http.DefaultClient.CloseIdleConnections()

	if _, created := behaviourOf(t, s).Set(behaviour.NewBlock{Client: netip.MustParseAddr(blocked), By: decisions.Dashboard, NetClass: netclass.Hosting, Duration: time.Hour, Time: time.Now()}); !created {
		t.Fatal("the client is blocked already")
	}
	for i := range 4 {
		if got, want := get("/form", limited), []int{200, 200, 200, 429}[i]; got != want {
			t.Fatalf("request %d with a limit of 3: %d", i+1, got)
		}
	}
	if get("/form", slow) != 200 || get("/form", slow) != 200 {
		t.Fatal("a client below its limit is stopped")
	}
	if a, b := failedLogin(t, s.addr, guessing), failedLogin(t, s.addr, guessing); a != 200 || b != 200 {
		t.Fatalf("the first failed logins: %d %d", a, b)
	}
	first := behaviourOf(t, s)
	watch.Store(true)

	var sent, answered atomic.Int64
	bad := make(chan string, 1)
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		c := http.Client{Timeout: 20 * time.Second}
		for {
			select {
			case <-stop:
				return
			default:
			}
			for _, x := range []struct {
				path, ip string
				want     int
			}{{"/hello", blocked, 403}, {"/form", limited, 429}} {
				sent.Add(1)
				got, err := visit(&c, s.addr, x.path, x.ip)
				if err != nil {
					continue // a connection Caddy closed: nothing passed
				}
				answered.Add(1)
				if got != x.want {
					select {
					case bad <- fmt.Sprintf("%s of %s: %d, want %d", x.path, x.ip, got, x.want):
					default:
					}
				}
			}
		}
	}()
	for i := range 9 {
		cfg, err := s.adapt()
		if err != nil {
			t.Fatal(err)
		}
		wait := func() { time.Sleep(20 * time.Millisecond) }
		if i%3 == 2 {
			refusedWith(t, cfg, wait)
		} else if err := loadWith(t, cfg, wait); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	<-done
	http.DefaultClient.CloseIdleConnections()
	if n := passed.Load(); n != 0 {
		t.Errorf("%d requests of stopped clients reached the backend", n)
	}
	select {
	case m := <-bad:
		t.Error(m)
	default:
	}
	if answered.Load() < 50 {
		t.Errorf("only %d of %d requests got an answer: too few for a test", answered.Load(), sent.Load())
	}
	if behaviourOf(t, s) == first {
		t.Fatal("no reload replaced the module: the test shows nothing")
	}
	if got := []int{get("/form", slow), get("/form", slow)}; got[0] != 200 || got[1] != 429 {
		t.Errorf("the third and the fourth request with a limit of 3: %v, want [200 429]", got)
	}
	logins := 2
	for logins < 12 && failedLogin(t, s.addr, guessing) == 200 {
		logins++
	}
	if want := first.Engine.Thresholds(config.ScenarioLoginBruteforce).Count; logins != want {
		t.Errorf("a block after %d failed logins, two of them before the reloads; want %d", logins, want)
	}
	if b, ok := behaviourOf(t, s).RunningFor(netip.MustParseAddr(guessing)); !ok || b.Source.Scenario() != config.ScenarioLoginBruteforce {
		t.Errorf("the block for the failed logins: %+v %v", b, ok)
	}
}

// TestBehaviourSettingsChangedDuringAReload: the config brings another limit, and
// while its config loads the dashboard switches a scenario off. Both hold
// afterwards, and only what the dashboard did when the load fails.
func TestBehaviourSettingsChangedDuringAReload(t *testing.T) {
	for name, fails := range map[string]bool{"loaded": false, "refused": true} {
		t.Run(name, func(t *testing.T) {
			s := writeIngress(t, "a.example.test")
			s.start(s.dir)
			http.DefaultClient.CloseIdleConnections()
			before := behaviourOf(t, s)
			s.modules = map[string]string{"behaviour": `{"rate_limits": [{"id": "form", "route": "/form", "limit": 1, "window": "1h", "burst": 1, "mode": "block"}]}`}
			cfg, err := s.adapt()
			if err != nil {
				t.Fatal(err)
			}
			change := func() {
				if err := behaviourOf(t, s).ChangeScenarios(t.Context(), map[string]string{config.ScenarioPathProbing: config.BehaviourOff}, nil, nil); err != nil {
					t.Error(err)
				}
			}
			if fails {
				refusedWith(t, cfg, change)
			} else if err := loadWith(t, cfg, change); err != nil {
				t.Fatal(err)
			}
			http.DefaultClient.CloseIdleConnections()
			after := behaviourOf(t, s)
			if (after == before) != fails {
				t.Errorf("same module after the reload: %v", after == before)
			}
			if got := after.Engine.Mode(config.ScenarioPathProbing); got != config.BehaviourOff {
				t.Errorf("the scenario switched off in the dashboard is %s", got)
			}
			want := []int{200, 429}
			if fails {
				want = []int{200, 200}
			}
			for i, w := range want {
				if got, err := visit(http.DefaultClient, s.addr, "/form", "20.9.0.1"); err != nil || got != w {
					t.Errorf("request %d to the form: %d %v, want %d", i+1, got, err, w)
				}
			}
		})
	}
}
