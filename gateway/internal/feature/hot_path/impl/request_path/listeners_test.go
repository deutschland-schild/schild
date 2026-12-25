package request_path

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// listener keeps what it hears.
type listener struct{ heard []hot_path.FinishedRequest }

func (l *listener) Finished(request hot_path.FinishedRequest) { l.heard = append(l.heard, request) }

// Every listener gets the same record, whatever its place is among them: whether an event is
// written, and with which number the visitor was blocked, is decided before the first one.
func TestListenersGetTheSameRecord(t *testing.T) {
	runInProcess(t, decide.ModeAutoblock, func(t *testing.T, e *tenv) {
		first, last := new(listener), new(listener)
		m := e.g.Modules()
		m.Finished = append([]hot_path.FinishedStage{first}, append(m.Finished, last)...) // the events are in between
		e.g.UseModules(m)
		incident := e.blockFrom(t, "203.0.113.9", sqli)
		for name, l := range map[string]*listener{"first": first, "last": last} {
			if len(l.heard) != 1 {
				t.Fatalf("the %s one heard %d requests, want 1", name, len(l.heard))
			}
			got := l.heard[0]
			if !got.Logged || got.Sampled || got.Incident != decisions.IncidentOfRecord(incident) || !got.DrewIncident() || got.Outcome != decide.Blocked || got.Status != 403 || got.Forwarded ||
				!got.WAFInspected || got.WAFScore == 0 || len(got.WAFRuleKeys) == 0 || got.Request.Host != "shop.example" || got.BytesOut == 0 {
				t.Errorf("the %s one heard %+v", name, got)
			}
		}
	})
}

// In a build without the events no request is logged, and the visitor gets a number all the same.
func TestNothingIsLoggedWithoutEvents(t *testing.T) {
	runInProcess(t, decide.ModeAutoblock, func(t *testing.T, e *tenv) {
		only := new(listener)
		m := e.g.Modules()
		m.Events, m.Finished = NoModules().Events, []hot_path.FinishedStage{only}
		e.g.UseModules(m)
		incident := e.blockFrom(t, "203.0.113.9", sqli)
		if len(only.heard) != 1 || only.heard[0].Logged || only.heard[0].Incident != decisions.IncidentOfRecord(incident) {
			t.Errorf("heard %+v", only.heard)
		}
	})
}

// The handler counts a panic by itself. It is no request with an outcome.
func TestPanicIsNotCountedAsRequest(t *testing.T) {
	g := New(Settings{Mode: decide.ModeObserve})
	only := new(listener)
	m := NoModules()
	m.Finished = []hot_path.FinishedStage{only}
	g.UseModules(m)
	g.Attribution.WebsiteOfHost = func(string) string { return "shop.example" }
	g.RecordPanic(httptest.NewRequest(http.MethodGet, "/", nil), "")
	if n := g.RequestCounts(time.Now()).Requests; n != 0 {
		t.Errorf("%d requests counted", n)
	}
	if len(only.heard) != 1 || !only.heard[0].Panicked || only.heard[0].Status != 503 || only.heard[0].Facts.Website != "shop.example" {
		t.Errorf("heard %+v", only.heard)
	}
}
