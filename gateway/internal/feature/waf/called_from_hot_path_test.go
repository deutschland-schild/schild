package waf

import (
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

// The value for a build without the module must not let a request pass by itself.
func TestNoWAFRefuses(t *testing.T) {
	if NoWAF.Ready() {
		t.Error("ready without rules")
	}
	gone := 0
	inspection, err := NoWAF.Inspect(httptest.NewRequest("GET", "/", nil), hot_path.InspectRequest{BodyGone: func() { gone++ }})
	var failed *hot_path.EvaluationError
	if !errors.As(err, &failed) || failed.Failure != hot_path.EvaluationHasNoRules {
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
