package hot_path

import (
	"io"
	"net/http"
	"net/netip"
	"time"
)

// A stage is what a feature does with every request. There are four kinds, each with one
// verb:
//
//	Lookup    gives a fact about the request
//	Answer    can answer the request itself
//	Inspect   checks the request with its body (inspection.go)
//	Finished  learns at the end what became of the request (finished_request.go)
//
// The hot path knows every stage by its name, so the order of the checks is code that one
// can read. A module hands its stage out through the interface Provides<Name>Stage, and
// No<Name>Stage stands for it in a build without the module. The methods of a stage run
// with every request, many at once: they must not wait for the database or the network.

// StageResult is what a stage that can answer says to a request.
type StageResult struct {
	Outcome StageOutcome
	// Sources name who decided, as the event of the request has them, such as
	// "crawler:bot". The stage may hand out the same slice again: nobody changes it.
	Sources []string

	// Reason is why a request that WouldHaveBlocked goes on (events.WouldBlockReasons).
	Reason string

	// Write sends the answer of Answered and returns its status.
	Write func(w http.ResponseWriter, r *http.Request) (status int)
	// Endpoint: Answered is no refusal. The request asked for an address of the stage
	// itself, such as a login form.
	Endpoint bool
	// Incident is the number on the page of Answered when the stage has stored an incident,
	// "" without one.
	Incident string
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

// GeoStage knows the country and the network of an address.
type GeoStage interface {
	Lookup(client netip.Addr) GeoFacts
}

type ProvidesGeoStage interface {
	GeoStage() GeoStage
}

// NoGeoStage knows nothing of any address.
var NoGeoStage ProvidesGeoStage = noGeoStage{}

type noGeoStage struct{}

func (s noGeoStage) GeoStage() GeoStage { return s }

func (noGeoStage) Lookup(netip.Addr) GeoFacts { return UnknownGeoFacts }

// AllowlistStage knows the own addresses.
type AllowlistStage interface {
	// Lookup looks for client among those of the operator and of website. Without a
	// website only those of the operator count.
	Lookup(client netip.Addr, website string, at time.Time) AllowlistFacts
}

type ProvidesAllowlistStage interface {
	AllowlistStage() AllowlistStage
}

// NoAllowlistStage knows no own address.
var NoAllowlistStage ProvidesAllowlistStage = noAllowlistStage{}

type noAllowlistStage struct{}

func (s noAllowlistStage) AllowlistStage() AllowlistStage { return s }

func (noAllowlistStage) Lookup(netip.Addr, string, time.Time) AllowlistFacts {
	return AllowlistFacts{}
}

// AccessLockStage keeps strangers out of a locked website. It comes before everything that
// could let a request pass.
type AccessLockStage interface {
	// Answer may take from r what the website must not see.
	Answer(r *http.Request, facts RequestFacts) StageResult
}

type ProvidesAccessLockStage interface {
	AccessLockStage() AccessLockStage
}

// NoAccessLockStage locks no website.
var NoAccessLockStage ProvidesAccessLockStage = noAccessLockStage{}

type noAccessLockStage struct{}

func (s noAccessLockStage) AccessLockStage() AccessLockStage { return s }

func (noAccessLockStage) Answer(*http.Request, RequestFacts) StageResult { return StageResult{} }

// BlockedAddressesStage refuses the addresses that somebody blocked by hand for a website.
// The hot path does not ask it for an own address.
type BlockedAddressesStage interface {
	Answer(r *http.Request, facts RequestFacts) StageResult
}

type ProvidesBlockedAddressesStage interface {
	BlockedAddressesStage() BlockedAddressesStage
}

// NoBlockedAddressesStage blocks no address.
var NoBlockedAddressesStage ProvidesBlockedAddressesStage = noBlockedAddressesStage{}

type noBlockedAddressesStage struct{}

func (s noBlockedAddressesStage) BlockedAddressesStage() BlockedAddressesStage { return s }

func (noBlockedAddressesStage) Answer(*http.Request, RequestFacts) StageResult {
	return StageResult{}
}

// CrawlerStage refuses the crawlers that a website does not want. It counts them itself.
type CrawlerStage interface {
	Answer(r *http.Request, facts RequestFacts) StageResult
}

type ProvidesCrawlerStage interface {
	CrawlerStage() CrawlerStage
}

// NoCrawlerStage lets every crawler pass.
var NoCrawlerStage ProvidesCrawlerStage = noCrawlerStage{}

type noCrawlerStage struct{}

func (s noCrawlerStage) CrawlerStage() CrawlerStage { return s }

func (noCrawlerStage) Answer(*http.Request, RequestFacts) StageResult { return StageResult{} }

// HumanCheckStage checks that a browser asks, and not a program. The hot path asks it
// twice.
type HumanCheckStage interface {
	// AnswerEndpoint answers a request for an address of the check itself. It comes right
	// after the access lock, so that nothing else stops a visitor who sends the solution.
	AnswerEndpoint(r *http.Request, facts RequestFacts) StageResult
	// Answer sends the page with the check. It comes last before the inspection, and may
	// take from r what the website must not see. overObservedLimit: the BehaviourStage has
	// just said WouldHaveBlocked.
	Answer(r *http.Request, facts RequestFacts, overObservedLimit bool) StageResult
}

type ProvidesHumanCheckStage interface {
	HumanCheckStage() HumanCheckStage
}

// NoHumanCheckStage checks no browser.
var NoHumanCheckStage ProvidesHumanCheckStage = noHumanCheckStage{}

type noHumanCheckStage struct{}

func (s noHumanCheckStage) HumanCheckStage() HumanCheckStage { return s }

func (noHumanCheckStage) AnswerEndpoint(*http.Request, RequestFacts) StageResult {
	return StageResult{}
}

func (noHumanCheckStage) Answer(*http.Request, RequestFacts, bool) StageResult {
	return StageResult{}
}

// BehaviourStage looks at a client over several of its requests: its blocks, the rate
// limits and the scenarios.
type BehaviourStage interface {
	// Answer looks for a block of the client and takes the request into the rate limits.
	// The hot path asks only for a client whose address it knows. WouldHaveBlocked is a rate
	// limit that only observes. What the stage has to remember of this request lies in the
	// WatchedRequest, which is never nil.
	Answer(r *http.Request, facts RequestFacts) (WatchedRequest, StageResult)
}

// WatchedRequest is a request that the BehaviourStage let pass. The hot path calls it again
// and does not look inside.
type WatchedRequest interface {
	// AnswerInspected is asked when the rules let the request pass and before it goes to
	// the website: only now the user name of a login is known.
	AnswerInspected(r *http.Request, inspected InspectedRequest) StageResult
	// Finished is not called for a request that this stage has answered.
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

type ProvidesBehaviourStage interface {
	BehaviourStage() BehaviourStage
}

// NoBehaviourStage watches nobody.
var NoBehaviourStage ProvidesBehaviourStage = noBehaviourStage{}

type noBehaviourStage struct{}

func (s noBehaviourStage) BehaviourStage() BehaviourStage { return s }

func (noBehaviourStage) Answer(*http.Request, RequestFacts) (WatchedRequest, StageResult) {
	return notWatched{}, StageResult{}
}

type notWatched struct{}

func (notWatched) AnswerInspected(*http.Request, InspectedRequest) StageResult {
	return StageResult{}
}

func (notWatched) Finished(FinishedRequest) {}

// GroupStage says whether this gateway takes traffic from the balancer of its group.
type GroupStage interface {
	// InService: the balancer may send requests. It is false until the gateway has the
	// state of the group, and while it leaves.
	InService() bool
	// Leaving: the gateway stops soon. Every answer then asks the client to close the
	// connection.
	Leaving() bool
}

type ProvidesGroupStage interface {
	GroupStage() GroupStage
}

// NoGroupStage is a gateway alone: always in service.
var NoGroupStage ProvidesGroupStage = noGroupStage{}

type noGroupStage struct{}

func (s noGroupStage) GroupStage() GroupStage { return s }

func (noGroupStage) InService() bool { return true }

func (noGroupStage) Leaving() bool { return false }

var (
	_ GeoStage              = noGeoStage{}
	_ AllowlistStage        = noAllowlistStage{}
	_ AccessLockStage       = noAccessLockStage{}
	_ BlockedAddressesStage = noBlockedAddressesStage{}
	_ CrawlerStage          = noCrawlerStage{}
	_ HumanCheckStage       = noHumanCheckStage{}
	_ BehaviourStage        = noBehaviourStage{}
	_ WatchedRequest        = notWatched{}
	_ GroupStage            = noGroupStage{}
)
