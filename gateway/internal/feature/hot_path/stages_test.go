package hot_path

import (
	"errors"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// In a build without the module, the value for "not there" stands for the stage. It has
// nothing to say, and nobody has to check for nil.
func TestAbsentStagesHaveNothingToSay(t *testing.T) {
	r := httptest.NewRequest("POST", "https://shop.example/login?a=1", nil)
	client := netip.MustParseAddr("192.0.2.7")
	facts := RequestFacts{Start: time.Now(), Website: "shop.example", Client: client}

	if got := NoGeoStage.GeoStage().Lookup(client); got != UnknownGeoFacts {
		t.Errorf("geo: %+v", got)
	}
	if got := NoAllowlistStage.AllowlistStage().Lookup(client, "shop.example", facts.Start); got != (AllowlistFacts{}) {
		t.Errorf("allowlist: %+v", got)
	}
	if facts.FromOwnAddress() {
		t.Error("allowlist: the address is an own one")
	}
	watched, behaviour := NoBehaviourStage.BehaviourStage().Answer(r, facts)
	if watched == nil {
		t.Fatal("behaviour: no WatchedRequest")
	}
	for stage, result := range map[string]StageResult{
		"access lock":         NoAccessLockStage.AccessLockStage().Answer(r, facts),
		"blocked addresses":   NoBlockedAddressesStage.BlockedAddressesStage().Answer(r, facts),
		"crawlers":            NoCrawlerStage.CrawlerStage().Answer(r, facts),
		"human check address": NoHumanCheckStage.HumanCheckStage().AnswerEndpoint(r, facts),
		"human check":         NoHumanCheckStage.HumanCheckStage().Answer(r, facts, true),
		"behaviour":           behaviour,
		"behaviour inspected": watched.AnswerInspected(r, InspectedRequest{}),
	} {
		if result.Outcome != GoesOn || result.Write != nil || result.Sources != nil {
			t.Errorf("%s: %+v, want nothing", stage, result)
		}
	}
	watched.Finished(FinishedRequest{})
	NoFinishedStage.FinishedStage().Finished(FinishedRequest{})

	group := NoGroupStage.GroupStage()
	if !group.InService() || group.Leaving() {
		t.Errorf("group: in service %v, leaving %v, want a gateway that serves", group.InService(), group.Leaving())
	}
}

// The absent inspection is the one that must not let a request pass by itself.
func TestAbsentInspectionRefuses(t *testing.T) {
	stage := NoInspectStage.InspectStage()
	if stage.Ready() {
		t.Error("ready without rules")
	}
	gone := 0
	inspection, err := stage.Inspect(httptest.NewRequest("GET", "/", nil), InspectRequest{BodyGone: func() { gone++ }})
	var failed *EvaluationError
	if !errors.As(err, &failed) || failed.Failure != EvaluationHasNoRules {
		t.Fatalf("%v, want that there are no rules", err)
	}
	if inspection == nil {
		t.Fatal("no Inspection")
	}
	if found := inspection.Findings(); found.Rules != nil || found.Hits != nil || found.Score != 0 {
		t.Errorf("found %+v", found)
	}
	if body, err := inspection.Body(); body != nil || err == nil {
		t.Errorf("body %v, %v: nobody has read it", body, err)
	}
	if inspection.BodyBytes() != 0 || inspection.Duration() != 0 || inspection.Parameters() != nil {
		t.Error("the inspection says that it did something")
	}
	for range 2 {
		if err := inspection.Close(); err != nil {
			t.Error(err)
		}
	}
	if gone != 1 {
		t.Errorf("BodyGone called %d times, want once", gone)
	}
}

func TestInspectionErrorsDiffer(t *testing.T) {
	cause := errors.New("too many parts")
	var read *BodyReadError
	var evaluation *EvaluationError
	if err := error(&BodyReadError{Err: cause}); !errors.As(err, &read) || errors.As(err, &evaluation) || !errors.Is(err, cause) {
		t.Errorf("%v does not say that reading the body failed", err)
	}
	seen := map[string]bool{}
	for failure := EvaluationHasNoRules; failure <= EvaluationOfTooManyArguments; failure++ {
		text := (&EvaluationError{Failure: failure}).Error()
		if seen[text] || failure.String() == EvaluationFailure(255).String() {
			t.Errorf("failure %d has no text of its own: %s", failure, text)
		}
		seen[text] = true
	}
}

// Until the geo module brings its stage, both know the same of an unknown address.
func TestUnknownGeoIsTheSame(t *testing.T) {
	if u := modules.UnknownGeo; UnknownGeoFacts != (GeoFacts{Country: u.Country, City: u.City, ASN: u.ASN, ASOrg: u.ASOrg, NetClass: u.NetClass}) {
		t.Errorf("%+v and %+v", UnknownGeoFacts, u)
	}
}
