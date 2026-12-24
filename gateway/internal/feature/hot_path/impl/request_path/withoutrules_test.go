package request_path

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// withoutWAF takes the module schild.waf from the build of the gate. on is
// whether a rule repository is on all the same.
func withoutWAF(e *tenv) (on *atomic.Bool) {
	m := *e.g.mods.Load()
	m.Inspect = hot_path.NoInspectStage.InspectStage()
	e.g.UseModules(m)
	on = new(atomic.Bool)
	e.g.RulesOff = func() bool { return !on.Load() }
	return on
}

func send(t *testing.T, e *tenv, path, body string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

const attackPath = "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"

// A gate without the module lets nothing pass while a rule repository is on:
// also when that comes from the group after the start, or nobody said so.
func TestWithoutWAFFailsClosed(t *testing.T) {
	e := newEnv(t, decide.ModeAutoblock)
	on := withoutWAF(e)
	check := func(when string, want int, loaded bool) {
		t.Helper()
		before := e.hits.Load()
		for _, path := range []string{attackPath, "/hello"} {
			if got := send(t, e, path, "a=b"); got != want {
				t.Errorf("%s: %s answers %d, want %d", when, path, got, want)
			}
		}
		if passed := e.hits.Load() != before; passed != loaded {
			t.Errorf("%s: requests passed: %v", when, passed)
		}
		if e.g.Loaded() != loaded {
			t.Errorf("%s: Loaded is %v", when, !loaded)
		}
	}
	check("every repository off", http.StatusOK, true)
	on.Store(true)
	check("a repository on", http.StatusServiceUnavailable, false)
	e.g.RulesOff = nil
	check("nothing known of the repositories", http.StatusServiceUnavailable, false)
}

// Without rules the body reaches the backend as it came, from memory and from
// a temp file, and the hard limit of its size holds.
func TestWithoutWAFBodies(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	e := newEnv(t, decide.ModeAutoblock)
	withoutWAF(e)
	set := e.g.Settings()
	set.Limits = hard_limits.Limits{Body: 1 << 20, Args: 100, JSONDepth: 16}
	e.g.SetSettings(set)
	for name, n := range map[string]int{"memory": 1000, "file": int(bodylimit.WaitingMemoryBodyBytes) * 3} {
		body := "a=" + strings.Repeat("x", n)
		if got := send(t, e, "/", body); got != http.StatusOK {
			t.Errorf("%s: %d", name, got)
		}
		sum := sha256.Sum256([]byte(body))
		if e.lastBody.Load() != hex.EncodeToString(sum[:]) {
			t.Errorf("%s: the backend got another body", name)
		}
	}
	before := e.hits.Load()
	if got := send(t, e, "/", "a="+strings.Repeat("x", 1<<20)); got != http.StatusRequestEntityTooLarge || e.hits.Load() != before {
		t.Errorf("a body above the limit: %d, passed: %v", got, e.hits.Load() != before)
	}
	// The same without a Content-Length: only reading it tells the size.
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/", io.MultiReader(strings.NewReader("a="+strings.Repeat("x", 1<<20))))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge || e.hits.Load() != before {
		t.Errorf("a chunked body above the limit: %d, passed: %v", resp.StatusCode, e.hits.Load() != before)
	}
	left, err := os.ReadDir(dir)
	if err != nil || len(left) != 0 {
		t.Errorf("temp files left: %v, %v", left, err)
	}
	if rows := e.events(t, stored_events.EventFilter{Outcome: decide.Blocked}); len(rows) != 2 {
		t.Errorf("%d blocked events, want the two of the limit", len(rows))
	}
}
