package hot_path

import (
	"errors"
	"testing"
)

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
