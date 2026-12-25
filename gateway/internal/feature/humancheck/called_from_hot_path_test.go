package humancheck

import (
	"net/http/httptest"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

// In a build without the module every request goes on, and nobody is named as the reason.
func TestNoHumanCheckHasNothingToSay(t *testing.T) {
	r := httptest.NewRequest("POST", "https://shop.example/login?a=1", nil)
	facts := hot_path.RequestFacts{Website: "shop.example"}
	for question, result := range map[string]hot_path.StageResult{
		"the solution of a task": NoHumanCheck.AnswerEndpoint(r, facts),
		"a visitor":              NoHumanCheck.Answer(r, facts, false),
		"over an observed limit": NoHumanCheck.Answer(r, facts, true),
	} {
		if result.Outcome != hot_path.GoesOn || result.Write != nil || result.Sources != nil {
			t.Errorf("%s: %+v, want nothing", question, result)
		}
	}
}
