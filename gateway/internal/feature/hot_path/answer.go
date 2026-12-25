package hot_path

import (
	"io"
	"net/http"

	"github.com/deutschland-schild/schild/contract/decisions"
)

// A stage is one place in the order of the checks, and one feature is asked there. The hot path
// calls a feature through its CalledFromHotPath, in one of four kinds, each with one verb:
//
//	Lookup    gives a fact about the request (request_facts.go)
//	Answer    can answer the request itself
//	Inspect   checks the request with its body (inspection.go)
//	Finished  learns at the end what became of the request (finished_request.go)
//
// The methods run with every request, many at once: they must not wait for the database or the
// network. Three features answer with the same parameters and the same result. There the name
// also says what is answered (AnswerCrawler), because modules find each other by their methods.

// StageResult is what a feature that can answer says to a request.
type StageResult struct {
	Outcome StageOutcome
	// Sources name who decided, as the event of the request has them, such as
	// "crawler:bot". The stage may hand out the same slice again: nobody changes it.
	Sources []decisions.Source

	// Reason is why a request that WouldHaveBlocked goes on (events.WouldBlockReasons).
	Reason string

	// Write sends the answer of Answered and returns its status.
	Write func(w http.ResponseWriter, r *http.Request) (status int)
	// Endpoint: Answered is no refusal. The request asked for an address of the stage
	// itself, such as a login form.
	Endpoint bool
	// Incident is the number on the page of Answered when the stage has stored an incident,
	// "" without one.
	Incident decisions.Incident
}

// StageOutcome is one of three. The zero value lets the request go on.
type StageOutcome uint8

const (
	// GoesOn: the stage has nothing to say.
	GoesOn StageOutcome = iota
	// Answered: nobody after this stage sees the request, and the website does not either.
	Answered
	// WouldHaveBlocked: the request goes on, but the stage would have refused it if it did
	// not only observe.
	WouldHaveBlocked
)

// WatchedRequest is a request that the module schild.behaviour let pass. The hot path calls it
// again and does not look inside.
type WatchedRequest interface {
	// AnswerInspected is asked when the rules let the request pass and before it goes to
	// the website: only now the user name of a login is known.
	AnswerInspected(r *http.Request, inspected InspectedRequest) StageResult
	// Finished is not called for a request that was answered.
	Finished(request FinishedRequest)
}

// InspectedRequest is what the hot path hands from the inspection to the behaviour.
type InspectedRequest struct {
	// Body returns the body from its start, nil for a request without one.
	Body func() (io.Reader, error)
	// Parameters are the names in the query and the body, never their values.
	Parameters []string
	// CountedRules are those of InspectionFindings.
	CountedRules []int
}
