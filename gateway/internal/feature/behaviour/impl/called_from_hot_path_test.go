package impl

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

// setAnswers is an engine that answers what the test sets, and keeps what it was asked.
type setAnswers struct {
	block        behaviour.Block
	blocked      bool
	hit, wait    behaviour_engine.RateLimitHit
	shape        decisions.Incident // incident of the wave with the shape of every request
	falseBot     bool
	checked      behaviour_engine.Request
	observed     behaviour_engine.Request
	outcome      behaviour_engine.Outcome
	observations int
}

func (a *setAnswers) Check(r *behaviour_engine.Request) (behaviour.Block, bool, behaviour_engine.RateLimitHit) {
	a.checked = *r
	return a.block, a.blocked, a.hit
}

func (*setAnswers) ResolveLogin(*behaviour_engine.Request, func() behaviour_engine.Form) []string {
	return []string{"log"}
}

func (a *setAnswers) AccountWait(*behaviour_engine.Request, uint64) behaviour_engine.RateLimitHit {
	return a.wait
}

func (a *setAnswers) ShapeBlocked(string, time.Time) (decisions.Incident, bool) {
	return a.shape, !a.shape.IsZero()
}

func (a *setAnswers) Observe(r *behaviour_engine.Request, outcome behaviour_engine.Outcome) {
	a.observed, a.outcome = *r, outcome
	a.observations++
}

func (*setAnswers) JA4Header() string                     { return "" }
func (*setAnswers) FingerprintID(kind, raw string) string { return kind }
func (*setAnswers) HashUser(name string) uint64           { return uint64(len(name)) }
func (a *setAnswers) IsFalseBot(string, netip.Addr) bool  { return a.falseBot }

func loginRequest() (*http.Request, hot_path.RequestFacts) {
	r := httptest.NewRequest("POST", "https://shop.example/wp-login.php", nil)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r, hot_path.RequestFacts{Website: "shop.example", Client: netip.MustParseAddr("203.0.113.7"), Start: time.Now()}
}

func TestAnswerBeforeTheInspection(t *testing.T) {
	for name, tc := range map[string]struct {
		answers  setAnswers
		outcome  hot_path.StageOutcome
		source   decisions.Source
		incident decisions.Incident
		status   int
	}{
		"nothing to say": {},
		"blocked client": {setAnswers{blocked: true, block: behaviour.Block{Source: decisions.Behaviour("login_bruteforce"), Incident: decisions.IncidentOfRecord("ABCD-EFGH")}}, hot_path.Answered, decisions.Behaviour("login_bruteforce"), decisions.IncidentOfRecord("ABCD-EFGH"), 403},
		"rate limit":     {setAnswers{hit: behaviour_engine.RateLimitHit{LimitID: "contact", RetryAfter: time.Minute}}, hot_path.Answered, decisions.RateLimit("contact"), decisions.Incident{}, 429},
		"observed limit": {setAnswers{hit: behaviour_engine.RateLimitHit{Observed: true}}, hot_path.WouldHaveBlocked, decisions.Source{}, decisions.Incident{}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			r, facts := loginRequest()
			watched, got := answerWatched(&tc.answers, r, facts)
			if watched == nil || got.Outcome != tc.outcome || got.Incident != tc.incident {
				t.Fatalf("%v, %+v", watched, got)
			}
			if tc.status != 0 {
				w := httptest.NewRecorder()
				if status := got.Write(w, r); status != tc.status || w.Code != tc.status || !slices.Equal(got.Sources, []decisions.Source{tc.source}) {
					t.Errorf("status %d, written %d, sources %v", status, w.Code, got.Sources)
				}
			}
		})
	}
}

// What the module learns of a request comes from the facts of the hot path.
func TestAnswerReadsTheFacts(t *testing.T) {
	a := &setAnswers{falseBot: true}
	r, facts := loginRequest()
	facts.ClientIsProxy, facts.ClientAttribution = true, "xff"
	answerWatched(a, r, facts)
	if q := a.checked; !q.BotImpersonator || !q.TrustedProxy || q.Allowlisted || q.WebsiteAllowlisted || q.IP != facts.Client || q.Client.Attribution != "xff" ||
		q.Method != "POST" || q.Host != "shop.example" || q.Path != "/wp-login.php" || !q.Received.Equal(facts.Start) {
		t.Errorf("%+v", q)
	}
}

func TestAnswerAfterTheInspection(t *testing.T) {
	body := func() (io.Reader, error) { return strings.NewReader("log=anna&pwd=x"), nil }
	inspected := hot_path.InspectedRequest{Body: body, CountedRules: []int{942100}}

	r, facts := loginRequest()
	watched, _ := answerWatched(&setAnswers{shape: decisions.IncidentOfRecord("WAVE-0001")}, r, facts)
	if got := watched.AnswerInspected(r, inspected); got.Outcome != hot_path.Answered || got.Incident != decisions.IncidentOfRecord("WAVE-0001") || !slices.Equal(got.Sources, []decisions.Source{behaviour_engine.ShapeSource}) {
		t.Errorf("a wave of this shape: %+v", got)
	}
	watched, _ = answerWatched(&setAnswers{wait: behaviour_engine.RateLimitHit{LimitID: "distributed", RetryAfter: time.Second}}, r, facts)
	if got := watched.AnswerInspected(r, inspected); got.Outcome != hot_path.Answered || !slices.Equal(got.Sources, []decisions.Source{decisions.RateLimit("distributed")}) {
		t.Errorf("an account under attack: %+v", got)
	}

	a := &setAnswers{}
	watched, _ = answerWatched(a, r, facts)
	if got := watched.AnswerInspected(r, inspected); got.Outcome != hot_path.GoesOn {
		t.Fatalf("%+v", got)
	}
	watched.Finished(hot_path.FinishedRequest{Facts: facts, Duration: time.Second, Forwarded: true, Status: 302, WAFCountedRules: []int{942100},
		ResponseHeader: http.Header{"Location": {"/wp-admin/"}, "Set-Cookie": {"session=secret; Path=/"}}})
	o := a.outcome
	if a.observations != 1 || !a.observed.Time.Equal(facts.Start.Add(time.Second)) || !o.Forwarded || !o.HasUser || o.UserHash != 4 || !slices.Equal(o.WAFRules, []int{942100}) ||
		o.Response.Status != 302 || o.Response.Location != "/wp-admin/" || !slices.Equal(o.Response.CookieNames, []string{"session"}) {
		t.Errorf("%+v", o)
	}
}
