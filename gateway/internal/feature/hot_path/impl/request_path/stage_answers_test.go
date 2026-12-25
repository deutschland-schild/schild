package request_path

import (
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// stageFunc stands for the access lock and answers what it says.
type stageFunc func(r *http.Request) hot_path.StageResult

func (f stageFunc) AnswerLockedWebsite(r *http.Request, _ hot_path.RequestFacts) hot_path.StageResult {
	return f(r)
}

// TestStageAnswers: the first stage that answers ends the request. The gate reads
// the body of a refused request to its end, an endpoint reads it itself, and
// neither is an incident.
func TestStageAnswers(t *testing.T) {
	e := newEnv(t, decide.ModeAutoblock)
	var body string
	answer := func(status int, endpoint bool) hot_path.StageResult {
		return hot_path.StageResult{Outcome: hot_path.Answered, Sources: []decisions.Source{decisions.NewSource("test", "answer")}, Endpoint: endpoint, Write: func(w http.ResponseWriter, r *http.Request) int {
			b, _ := io.ReadAll(r.Body)
			body = string(b)
			w.WriteHeader(status)
			return status
		}}
	}
	alsoUse(e.g, Modules{
		AccessLock: stageFunc(func(r *http.Request) hot_path.StageResult {
			switch r.URL.Path {
			case "/refused":
				return answer(503, false)
			case "/endpoint":
				return answer(204, true)
			}
			return hot_path.StageResult{}
		}),
		HumanCheck: humanCheckFunc(func(r *http.Request, _ hot_path.RequestFacts, _ bool) hot_path.StageResult {
			if r.URL.Path != "/" {
				t.Errorf("%s: a stage was asked after the answer", r.URL.Path)
			}
			return hot_path.StageResult{}
		}),
	})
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
	e.ev.FlushIncidents(t.Context())
	if n, err := stored_events.CountIncidents(t.Context(), e.st, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), ""); err != nil || n != 0 {
		t.Errorf("answers of modules made %d incidents (%v), want none", n, err)
	}
	if r := e.do(t, "GET", "/", "", "", nil); r.StatusCode != 200 || e.hits.Load() != 1 {
		t.Errorf("a request no stage answers: %d", r.StatusCode)
	}
}
