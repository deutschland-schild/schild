package gate

import (
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

type guardFunc func(r *http.Request) *modules.GuardAnswer

func (f guardFunc) Guard(r *http.Request, _ modules.GuardRequest) *modules.GuardAnswer { return f(r) }

// TestGuards: the first module that answers ends the request. The gate reads
// the body of a refused request to its end, an endpoint reads it itself, and
// neither is an incident.
func TestGuards(t *testing.T) {
	e := newEnv(t, decide.ModeAutoblock)
	var body string
	answer := func(status int, endpoint bool) *modules.GuardAnswer {
		return &modules.GuardAnswer{Source: "test:answer", Endpoint: endpoint, Write: func(w http.ResponseWriter, r *http.Request) int {
			b, _ := io.ReadAll(r.Body)
			body = string(b)
			w.WriteHeader(status)
			return status
		}}
	}
	e.g.UseModules(Modules{Allowlist: e.allow, Geo: e.g.mods.Load().Geo, Guards: []modules.Guard{
		guardFunc(func(*http.Request) *modules.GuardAnswer { return nil }),
		guardFunc(func(r *http.Request) *modules.GuardAnswer {
			switch r.URL.Path {
			case "/refused":
				return answer(503, false)
			case "/endpoint":
				return answer(204, true)
			}
			return nil
		}),
		guardFunc(func(r *http.Request) *modules.GuardAnswer {
			if r.URL.Path != "/" {
				t.Errorf("%s: a guard was asked after the answer", r.URL.Path)
			}
			return nil
		}),
	}})
	for _, c := range []struct {
		path   string
		status int
		body   string
	}{{"/refused", 503, ""}, {"/endpoint", 204, "a=1"}} {
		body = "not called"
		if r := e.do(t, "POST", c.path, "application/x-www-form-urlencoded", "a=1", nil); r.StatusCode != c.status || body != c.body {
			t.Errorf("%s: %d, the module read %q, want %d and %q", c.path, r.StatusCode, body, c.status, c.body)
		}
	}
	if n := e.hits.Load(); n != 0 {
		t.Errorf("%d answered requests reached the website", n)
	}
	e.g.FlushIncidents(t.Context())
	if n, err := e.st.CountIncidents(t.Context(), time.Now().Add(-time.Hour), time.Now().Add(time.Hour), ""); err != nil || n != 0 {
		t.Errorf("answers of modules made %d incidents (%v), want none", n, err)
	}
	if r := e.do(t, "GET", "/", "", "", nil); r.StatusCode != 200 || e.hits.Load() != 1 {
		t.Errorf("a request no guard answers: %d", r.StatusCode)
	}
}
