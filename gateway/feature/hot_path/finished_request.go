package hot_path

import (
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
)

// FinishedRequest is the record of a request at its end. Events, counters and the
// monitoring are made of it, and nothing else is kept of a request. Only the hot path
// writes it: a stage says its result, and the hot path enters it.
//
// A field that one feature fills begins with the name of that feature. The others name
// none.
type FinishedRequest struct {
	Facts RequestFacts
	// Request is the request as it was inspected: host, path, method, headers. Whoever gets
	// the record reads it before the call returns, keeps nothing of it and leaves its body
	// alone.
	Request *http.Request

	// Outcome is one of lib/decide: passed, logged, blocked or would_block.
	Outcome string
	// Sources name who decided, such as "crs" or "crawler:bot".
	Sources []decisions.Source
	// WouldBlockReason is why a request of the outcome would_block has passed.
	WouldBlockReason string
	// LimitCode names the hard limit that refused the request ("too_many_args"), "" when
	// none did. NotReady: the limit is waf_timeout because there are no rules yet.
	LimitCode string
	NotReady  bool
	// Answered: a stage has answered the request itself, a refusal or a page of its own.
	Answered bool
	// WaitingPage: the visitor got the waiting page in place of an error.
	WaitingPage bool
	// Panicked: the way of the request ended in a panic, and everything else but Request,
	// Status and Facts.Website is empty.
	Panicked bool

	// Incident is the number on the page that the visitor got, "" without one.
	// IncidentJoined: it is that of an earlier request of the same client, which has the
	// row in the database.
	Incident       decisions.Incident
	IncidentJoined bool

	// Logged: an event is written for this request, with the number Facts.EventID. Sampled:
	// nothing was remarkable about it, it is written as one of many.
	Logged  bool
	Sampled bool

	// Status is that of the answer, 0 when nobody has written one.
	Status int
	// Duration is from Facts.Start to the end of the answer. Timed is false when it says
	// nothing about the website: an upgraded connection or a stream of events.
	Duration time.Duration
	Timed    bool
	BytesIn  int64
	BytesOut int64

	// Forwarded: the website got the request. ResponseHeader is that of its answer, nil when
	// it got none.
	Forwarded        bool
	ResponseHeader   http.Header
	UpstreamDuration time.Duration
	UpstreamFailure  UpstreamFailure

	// Rechecked: the request was checked more than once, because Caddy rewrote it in
	// between. It is one record nevertheless. CheckedPaths are the paths of the checks.
	Rechecked    bool
	CheckedPaths []string

	// WAFInspected: the rules saw the request, whether they came to a result or not.
	WAFInspected bool
	WAFDuration  time.Duration
	// The others are those of InspectionFindings. A request that a limit refused has no
	// WAFCountedRules.
	WAFFindings      []events.MatchedRule
	WAFRuleKeys      []string
	WAFTopRules      [3]string
	WAFBlockingRules []string
	WAFCountedRules  []int
	WAFScore         int
	WAFTopMessage    string

	// BehaviourOverObservedLimit: a rate limit that only observes would have answered 429.
	BehaviourOverObservedLimit bool

	// CrawlersDecided: the outcome blocked or would_block is that of the crawler policy
	// alone.
	CrawlersDecided bool

	// HumanCheckAnswered: the visitor got the browser check, or an answer to its solution.
	HumanCheckAnswered bool
}

// DrewIncident: the request is the first one of its incident, which has to be stored. A stage
// that answers with a number of its own has stored that incident itself.
func (r *FinishedRequest) DrewIncident() bool {
	return !r.Incident.IsZero() && !r.IncidentJoined && !r.Answered
}

// SuppressedByQuietAllowlist reports whether an operator quiet bypass_waf
// allowlist entry omits this request from normal event, hourly summary, and
// traffic recording (RFC-0187). Hard-limit refusals and requests that drew an
// incident are never suppressed.
func (r *FinishedRequest) SuppressedByQuietAllowlist() bool {
	return r.Facts.Allowlist.Quiet && r.LimitCode == "" && r.Incident.IsZero()
}

// UpstreamFailure is what went wrong between the gateway and the website. An error that the
// website sends itself is none.
type UpstreamFailure uint8

const (
	UpstreamAnswered UpstreamFailure = iota
	// UpstreamUnreachable: no answer, such as a refused connection.
	UpstreamUnreachable
	// UpstreamTooSlow: no answer in time.
	UpstreamTooSlow
)

// FinishedStage learns what became of a request. The hot path calls it after the answer and
// still inside the request, so it writes through a queue. There can be many of them, and
// they have no order among them.
type FinishedStage interface {
	Finished(request FinishedRequest)
}

// ProvidesFinishedStage is a module that listens to the end of every request.
type ProvidesFinishedStage interface {
	FinishedStage() FinishedStage
}

// NoFinishedStage hears nothing. It is for a module that is in the build and switched off:
// a build without the module has one listener less.
var NoFinishedStage ProvidesFinishedStage = noFinishedStage{}

type noFinishedStage struct{}

func (s noFinishedStage) FinishedStage() FinishedStage { return s }

func (noFinishedStage) Finished(FinishedRequest) {}

var (
	_ FinishedStage         = noFinishedStage{}
	_ ProvidesFinishedStage = noFinishedStage{}
)
